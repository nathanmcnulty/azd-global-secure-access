Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-GsaBoolean {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object]$Value,
        [bool]$Default = $false
    )

    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) {
        return $Default
    }
    if ($Value -is [bool]) {
        return $Value
    }

    switch ([string]$Value.Trim().ToLowerInvariant()) {
        { $_ -in '1', 'true', 'yes', 'on', 'enabled' } { return $true }
        { $_ -in '0', 'false', 'no', 'off', 'disabled' } { return $false }
        default { throw "Value '$Value' is not a valid boolean." }
    }
}

function Get-GsaList {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object]$Value,
        [string]$Separator = ','
    )

    if ($null -eq $Value) {
        return [string[]]@()
    }

    $items = if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        @($Value)
    } else {
        @([string]$Value -split [regex]::Escape($Separator))
    }

    return [string[]]@(
        $items |
            ForEach-Object { [string]$_ } |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ } |
            Select-Object -Unique
    )
}

function Get-GsaEnvironmentValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Name,
        [AllowNull()]
        [string]$Default,
        [switch]$Required
    )

    $value = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($value)) {
        $value = $Default
    }
    if ($Required -and [string]::IsNullOrWhiteSpace($value)) {
        throw "Required azd environment value '$Name' is not set."
    }
    return $value
}

function Assert-GsaPreviewGate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Feature,
        [bool]$Enabled
    )

    if (-not $Enabled) {
        return
    }

    $accepted = Get-GsaBoolean -Value $env:GSA_ACCEPT_GRAPH_BETA_TERMS
    if (-not $accepted) {
        throw "$Feature uses Microsoft Graph beta. Set GSA_ACCEPT_GRAPH_BETA_TERMS=true after reviewing the documented preview limitations."
    }
}

function Get-GsaPlainTextToken {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ResourceUrl
    )

    $token = (Get-AzAccessToken -ResourceUrl $ResourceUrl).Token
    if ($token -is [System.Security.SecureString]) {
        return $token | ConvertFrom-SecureString -AsPlainText
    }
    return [string]$token
}

function Connect-GsaGraph {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string[]]$Scopes,
        [ValidateSet('Global', 'USGov', 'USGovDoD', 'China')]
        [string]$Environment = 'Global',
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$TenantId,
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$ExpectedAccount,
        [bool]$AllowInteractive = $false
    )

    $expectedAccountName = ([string]$ExpectedAccount).Trim()
    if ($expectedAccountName -notmatch '^[^@\s]+@[^@\s]+$') {
        throw 'ExpectedAccount must be a nonempty user principal name.'
    }

    $targetTenant = [guid]::Empty
    if (-not [guid]::TryParse($TenantId, [ref]$targetTenant) -or $targetTenant -eq [guid]::Empty) {
        throw 'A valid target Azure tenant ID is required before Microsoft Graph authentication.'
    }
    Assert-GsaPreviewGate -Feature 'Global Secure Access Graph session probe' -Enabled $true

    $comparison = [StringComparison]::OrdinalIgnoreCase
    $targetCloud = foreach ($name in 'Global', 'USGov', 'USGovDoD', 'China') {
        if ([string]::Equals($name, $Environment, $comparison)) { $name }
    }
    if (-not $targetCloud) { throw 'Invalid Microsoft Graph environment.' }
    foreach ($scope in $Scopes) {
        if ($scope -cnotmatch '\A[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)+\z') {
            throw 'The requested Microsoft Graph scopes are invalid.'
        }
    }
    # Ignore ambient defaults that could force a different authentication flow or request.
    $PSDefaultParameterValues = @{ Disabled = $true }
    try {
        $context = Get-MgContext -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null
    } catch {
        throw 'Microsoft Graph context validation failed.'
    }

    # Only absence permits sign-in. Never reconnect to repair an incompatible session.
    $startedSignIn = $null -eq $context
    if ($startedSignIn) {
        if (-not $AllowInteractive) { throw 'Microsoft Graph interactive authentication is not authorized.' }
        $connection = @{
            Scopes       = $Scopes
            TenantId     = $targetTenant.ToString('D')
            Environment  = $targetCloud
            LoginHint    = $expectedAccountName
            ContextScope = 'Process'
            NoWelcome    = $true
        }
        try {
            # The SDK can emit a last-resort challenge on its success stream.
            # Keep it in the operator's terminal, outside the caller's result.
            Connect-MgGraph @connection -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null | ForEach-Object {
                if ($_ -is [string] -and -not [Console]::IsOutputRedirected -and -not [Console]::IsInputRedirected -and
                    $_ -match 'https://(?:www\.)?microsoft\.com/devicelogin\b') {
                    $_ | Out-Host
                }
            }
            $context = Get-MgContext -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null
        } catch {
            throw 'Microsoft Graph sign-in or session verification failed.'
        }
    }
    if ($null -eq $context) { throw 'Microsoft Graph context validation failed.' }

    # Both paths validate the actual SDK context. Only this process's fresh
    # connection may report the SDK's automatic DeviceCode fallback.
    foreach ($field in @('TenantId', 'Environment', 'Account', 'AuthType', 'TokenCredentialType', 'ContextScope', 'Scopes')) {
        if (-not $context.PSObject.Properties[$field]) { throw 'Microsoft Graph context validation failed.' }
    }
    $contextTenant = [guid]::Empty
    $contextScope = [string]$context.ContextScope
    $validScope = [string]::Equals($contextScope, 'Process', $comparison) -or
        (-not $startedSignIn -and [string]::Equals($contextScope, 'CurrentUser', $comparison))
    $credential = [string]$context.TokenCredentialType
    $validCredential = [string]::Equals($credential, 'InteractiveBrowser', $comparison) -or
        ($startedSignIn -and [string]::Equals($credential, 'DeviceCode', $comparison))
    if ($context.TenantId -isnot [string] -or -not [guid]::TryParse($context.TenantId, [ref]$contextTenant) -or
        $contextTenant -eq [guid]::Empty -or $context.Environment -isnot [string] -or
        [string]::IsNullOrWhiteSpace($context.Environment) -or $context.Account -isnot [string] -or
        -not [string]::Equals($context.Account, $expectedAccountName, $comparison) -or
        ($context.AuthType -isnot [string] -and $context.AuthType -isnot [Enum]) -or
        ($context.TokenCredentialType -isnot [string] -and $context.TokenCredentialType -isnot [Enum]) -or
        ($context.ContextScope -isnot [string] -and $context.ContextScope -isnot [Enum]) -or
        -not [string]::Equals([string]$context.AuthType, 'Delegated', $comparison) -or
        -not $validCredential -or -not $validScope -or
        $context.Scopes -is [string] -or $context.Scopes -isnot [System.Collections.IEnumerable]) {
        throw 'Microsoft Graph context validation failed.'
    }
    if ($contextTenant -ne $targetTenant -or -not [string]::Equals($context.Environment, $Environment, $comparison)) {
        throw 'The current Microsoft Graph context does not match the required tenant and cloud.'
    }
    $grantedScopes = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($scope in $context.Scopes) {
        if ($scope -isnot [string] -or [string]::IsNullOrWhiteSpace($scope)) { throw 'Microsoft Graph context validation failed.' }
        $null = $grantedScopes.Add($scope)
    }

    # Even a matching cached session may prompt during SDK token acquisition.
    if (-not $AllowInteractive) {
        throw 'Microsoft Graph requests are blocked when interactive authentication is not authorized. Set GSA_GRAPH_ALLOW_INTERACTIVE=true only for an approved interactive run.'
    }
    $missing = @($Scopes | Where-Object { -not $grantedScopes.Contains($_) })
    if ($missing.Count -gt 0) {
        throw "The existing Microsoft Graph session lacks required scopes: $($missing -join ', '). Use an approved session with the required permissions."
    }
    try {
        Invoke-MgGraphRequest -Method GET -Uri '/beta/networkAccess/forwardingProfiles' -OutputType PSObject -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null | Out-Null
    } catch {
        throw 'The Microsoft Graph delegated session failed the read-only usability probe.'
    }
    return $context
}

function Assert-GsaTenantBinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][AllowEmptyString()][string]$AzureTenantId,
        [Parameter(Mandatory)][object]$AzureAccount,
        [Parameter(Mandatory)][object]$GraphContext
    )

    Assert-GsaAzureTenantBinding -SubscriptionId $SubscriptionId -AzureTenantId $AzureTenantId -AzureAccount $AzureAccount
    if ($GraphContext.TenantId -ne $AzureTenantId) {
        throw 'The Graph tenant does not match the selected Azure tenant.'
    }
}

function Assert-GsaAzureTenantBinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][AllowEmptyString()][string]$AzureTenantId,
        [Parameter(Mandatory)][object]$AzureAccount
    )

    if ([string]::IsNullOrWhiteSpace($SubscriptionId) -or [string]::IsNullOrWhiteSpace($AzureTenantId)) {
        throw 'Azure subscription and tenant are required before Graph mutation.'
    }
    if ($AzureAccount.id -ne $SubscriptionId -or $AzureAccount.tenantId -ne $AzureTenantId) {
        throw 'The selected Azure CLI subscription or tenant does not match the azd target.'
    }
}

function Get-GsaGraphEndpoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Global', 'USGov', 'USGovDoD', 'China')]
        [string]$Environment
    )

    switch ($Environment) {
        'Global' { return 'https://graph.microsoft.com' }
        'USGov' { return 'https://graph.microsoft.us' }
        'USGovDoD' { return 'https://dod-graph.microsoft.us' }
        'China' { return 'https://microsoftgraph.chinacloudapi.cn' }
    }
}

function Get-GsaCloudCapability {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$AzureCloud,
        [string]$GraphEnvironment
    )

    $definition = switch ($AzureCloud) {
        'AzureCloud' {
            [ordered]@{
                ExpectedGraphEnvironments = @('Global')
                ArmEndpoint               = 'https://management.azure.com/'
                GraphCoreRead             = $true
                ForwardingRules           = $true
                ForwardingMutation        = $true
                TenantOnboarding          = $true
                Licensing                 = $true
                Settings                  = $true
                DeploymentLogs            = $true
                Tls                       = $true
                Filtering                 = $true
                GraphMutation             = $true
                AzureDataPlane            = $true
                Evidence                  = 'Global Microsoft Graph networkAccess APIs and the template Azure data-plane endpoints are supported.'
            }
        }
        'AzureUSGovernment' {
            [ordered]@{
                ExpectedGraphEnvironments = @('USGov', 'USGovDoD')
                ArmEndpoint               = 'https://management.usgovcloudapi.net/'
                GraphCoreRead             = $true
                ForwardingRules           = $true
                ForwardingMutation        = $true
                TenantOnboarding          = $true
                Licensing                 = $true
                Settings                  = $false
                DeploymentLogs            = $false
                Tls                       = $false
                Filtering                 = $false
                GraphMutation             = $false
                AzureDataPlane            = $false
                Evidence                  = 'Forwarding profiles, forwarding policies, and policy rules document US Government L4/L5 support. TLS certificate APIs document global-only support, and the remaining template mutation/data-plane surfaces are not validated for this cloud.'
            }
        }
        'AzureChinaCloud' {
            [ordered]@{
                ExpectedGraphEnvironments = @('China')
                ArmEndpoint               = 'https://management.chinacloudapi.cn/'
                GraphCoreRead             = $false
                ForwardingRules           = $false
                ForwardingMutation        = $false
                TenantOnboarding          = $false
                Licensing                 = $true
                Settings                  = $false
                DeploymentLogs            = $false
                Tls                       = $false
                Filtering                 = $false
                GraphMutation             = $false
                AzureDataPlane            = $false
                Evidence                  = 'Subscribed SKU reads support China, but the required networkAccess forwarding and TLS APIs explicitly do not.'
            }
        }
        default {
            [ordered]@{
                ExpectedGraphEnvironments = @()
                ArmEndpoint               = $null
                GraphCoreRead             = $false
                ForwardingRules           = $false
                ForwardingMutation        = $false
                TenantOnboarding          = $false
                Licensing                 = $false
                Settings                  = $false
                DeploymentLogs            = $false
                Tls                       = $false
                Filtering                 = $false
                GraphMutation             = $false
                AzureDataPlane            = $false
                Evidence                  = "Azure cloud '$AzureCloud' is not in the validated capability matrix."
            }
        }
    }

    $environmentMatch = -not $GraphEnvironment -or $GraphEnvironment -in $definition.ExpectedGraphEnvironments
    return [pscustomobject]@{
        AzureCloud                = $AzureCloud
        GraphEnvironment          = $GraphEnvironment
        ExpectedGraphEnvironments = [string[]]$definition.ExpectedGraphEnvironments
        ArmEndpoint               = $definition.ArmEndpoint
        GraphCoreRead             = $definition.GraphCoreRead -and $environmentMatch
        ForwardingRules           = $definition.ForwardingRules -and $environmentMatch
        ForwardingMutation        = $definition.ForwardingMutation -and $environmentMatch
        TenantOnboarding          = $definition.TenantOnboarding -and $environmentMatch
        Licensing                 = $definition.Licensing -and $environmentMatch
        Settings                  = $definition.Settings -and $environmentMatch
        DeploymentLogs            = $definition.DeploymentLogs -and $environmentMatch
        Tls                       = $definition.Tls -and $environmentMatch
        Filtering                 = $definition.Filtering -and $environmentMatch
        GraphMutation             = $definition.GraphMutation -and $environmentMatch
        AzureDataPlane            = $definition.AzureDataPlane
        EnvironmentMatch          = $environmentMatch
        Evidence                  = $definition.Evidence
    }
}

function Assert-GsaCloudCapability {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Capability,
        [Parameter(Mandatory)]
        [ValidateSet(
            'GraphCoreRead',
            'ForwardingRules',
            'ForwardingMutation',
            'TenantOnboarding',
            'Licensing',
            'Settings',
            'DeploymentLogs',
            'Tls',
            'Filtering',
            'GraphMutation',
            'AzureDataPlane'
        )]
        [string]$Surface
    )

    if (-not $Capability.$Surface) {
        $expected = if ($Capability.ExpectedGraphEnvironments.Count -gt 0) {
            " Expected Graph environment: $($Capability.ExpectedGraphEnvironments -join ' or ')."
        } else {
            ''
        }
        throw "Surface '$Surface' is unsupported for Azure cloud '$($Capability.AzureCloud)' and Graph environment '$($Capability.GraphEnvironment)'.$expected $($Capability.Evidence)"
    }
}

function Get-GsaGraphCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Uri,
        [hashtable]$Headers,
        [ValidateRange(1, 1000)]
        [int]$MaximumPages = 100,
        [ValidateRange(1, 100000)]
        [int]$MaximumItems = 10000
    )

    $validationError = 'Graph collection pagination validation failed.'
    try {
        $context = Get-MgContext -ErrorAction Stop
    } catch {
        throw $validationError
    }

    $environment = if ($context -and $context.PSObject.Properties['Environment']) {
        [string]$context.Environment
    } else {
        ''
    }
    if ($environment -notin @('Global', 'USGov', 'USGovDoD', 'China')) {
        throw $validationError
    }

    $graphEndpoint = [uri](Get-GsaGraphEndpoint -Environment $environment)
    $resolvePageUri = {
        param(
            [string]$Candidate,
            [string]$ExpectedPath
        )

        if ([string]::IsNullOrWhiteSpace($Candidate) -or
            $Candidate.StartsWith('//', [System.StringComparison]::Ordinal) -or
            $Candidate.Contains('\')) {
            throw $validationError
        }
        foreach ($character in $Candidate.ToCharArray()) {
            if ([char]::IsControl($character)) {
                throw $validationError
            }
        }

        $absoluteUri = $null
        if ($Candidate.StartsWith('/', [System.StringComparison]::Ordinal)) {
            if (-not [uri]::TryCreate($graphEndpoint, $Candidate, [ref]$absoluteUri)) {
                throw $validationError
            }
        } elseif (-not [uri]::TryCreate($Candidate, [System.UriKind]::Absolute, [ref]$absoluteUri)) {
            throw $validationError
        }

        if ($absoluteUri.Scheme -ne 'https' -or
            -not [string]::IsNullOrEmpty($absoluteUri.UserInfo) -or
            -not [string]::IsNullOrEmpty($absoluteUri.Fragment) -or
            $absoluteUri.Port -ne 443 -or
            -not [string]::Equals($absoluteUri.DnsSafeHost, $graphEndpoint.DnsSafeHost, [System.StringComparison]::OrdinalIgnoreCase) -or
            ($ExpectedPath -and -not [string]::Equals($absoluteUri.AbsolutePath, $ExpectedPath, [System.StringComparison]::Ordinal))) {
            throw $validationError
        }

        return [pscustomobject]@{
            DispatchUri = $Candidate
            AbsoluteUri = $absoluteUri.AbsoluteUri
            Path        = $absoluteUri.AbsolutePath
        }
    }

    $items = [System.Collections.Generic.List[object]]::new()
    $visited = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $page = & $resolvePageUri $Uri $null
    $collectionPath = $page.Path
    $pageCount = 0
    while ($page) {
        if ($pageCount -ge $MaximumPages -or -not $visited.Add($page.AbsoluteUri)) {
            throw $validationError
        }
        $pageCount++

        $parameters = @{
            Method     = 'GET'
            Uri        = $page.DispatchUri
            OutputType = 'PSObject'
        }
        if ($Headers) {
            $parameters.Headers = $Headers
        }

        $response = Invoke-MgGraphRequest @parameters
        if (-not $response -or
            $response -is [System.Array] -or
            -not $response.PSObject.Properties['value']) {
            throw $validationError
        }
        $pageItems = $response.value
        if ($null -eq $pageItems -or
            $pageItems -is [string] -or
            $pageItems -is [System.Collections.IDictionary] -or
            $pageItems -isnot [System.Collections.IEnumerable]) {
            throw $validationError
        }
        foreach ($item in $pageItems) {
            if ($items.Count -ge $MaximumItems) {
                throw $validationError
            }
            $items.Add($item)
        }

        $page = $null
        if ($response.PSObject.Properties['@odata.nextLink'] -and $null -ne $response.'@odata.nextLink') {
            if ($response.'@odata.nextLink' -isnot [string]) {
                throw $validationError
            }
            $page = & $resolvePageUri ([string]$response.'@odata.nextLink') $collectionPath
        }
    }
    return $items.ToArray()
}

function ConvertTo-GsaNormalizedPort {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object[]]$Value
    )

    $ports = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in $Value) {
        foreach ($candidate in ([string]$entry -split ',')) {
            $candidate = $candidate.Trim()
            if (-not $candidate) {
                continue
            }
            $match = [regex]::Match($candidate, '^(?<start>\d{1,5})(?:\s*-\s*(?<end>\d{1,5}))?$')
            if (-not $match.Success) {
                throw "Port '$candidate' must be a single port or an ascending range."
            }
            $start = [int]$match.Groups['start'].Value
            $end = if ($match.Groups['end'].Success) { [int]$match.Groups['end'].Value } else { $start }
            if ($start -lt 1 -or $end -gt 65535 -or $start -gt $end) {
                throw "Port '$candidate' is outside 1-65535 or is not ascending."
            }
            $normalized = "$start-$end"
            if (-not $ports.Contains($normalized)) {
                $ports.Add($normalized)
            }
        }
    }
    if ($ports.Count -eq 0) {
        throw 'At least one port is required.'
    }
    return [string[]]@($ports | Sort-Object)
}

function Get-GsaNetworkAddress {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Net.IPAddress]$Address,
        [Parameter(Mandatory)]
        [int]$PrefixLength
    )

    $bytes = $Address.GetAddressBytes()
    $result = [byte[]]::new($bytes.Length)
    $remaining = $PrefixLength
    for ($index = 0; $index -lt $bytes.Length; $index++) {
        if ($remaining -ge 8) {
            $result[$index] = $bytes[$index]
            $remaining -= 8
        } elseif ($remaining -gt 0) {
            $mask = [byte]((0xff -shl (8 - $remaining)) -band 0xff)
            $result[$index] = [byte]($bytes[$index] -band $mask)
            $remaining = 0
        }
    }
    return [System.Net.IPAddress]::new($result)
}

function Get-GsaNormalizedDestination {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    $parts = $Value.Trim().Split(':', 2)
    if ($parts.Count -ne 2) {
        throw "Destination '$Value' must use type:value syntax."
    }
    $type = $parts[0].Trim().ToLowerInvariant()
    $hostValue = $parts[1].Trim().ToLowerInvariant()
    if (-not $hostValue) {
        throw "Destination '$Value' has no value."
    }

    switch ($type) {
        'fqdn' {
            if ($hostValue -notmatch '^[a-z0-9*][a-z0-9.*-]+$') {
                throw "FQDN '$hostValue' is invalid."
            }
            return [pscustomobject]@{ Type = 'fqdn'; Host = $hostValue }
        }
        'dnssuffix' {
            return [pscustomobject]@{ Type = 'dnsSuffix'; Host = $hostValue.TrimStart('.') }
        }
        { $_ -in 'ip', 'ipaddress', 'iprangecidr' } {
            $addressText, $prefixText = $hostValue.Split('/', 2)
            $address = $null
            if (-not [System.Net.IPAddress]::TryParse($addressText, [ref]$address)) {
                throw "IP destination '$hostValue' is invalid."
            }
            $maximum = if ($address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { 128 } else { 32 }
            $prefix = if ($prefixText) { [int]$prefixText } else { $maximum }
            if ($prefix -lt 0 -or $prefix -gt $maximum) {
                throw "IP prefix '$prefix' is invalid for '$addressText'."
            }
            $network = Get-GsaNetworkAddress -Address $address -PrefixLength $prefix
            return [pscustomobject]@{
                Type = 'ipRangeCidr'
                Host = "$($network.IPAddressToString)/$prefix"
            }
        }
        default { throw "Destination type '$type' is not supported. Use fqdn, dnsSuffix, or ip." }
    }
}

function Get-GsaSegmentKey {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$DestinationType,
        [Parameter(Mandatory)]
        [string]$DestinationHost,
        [Parameter(Mandatory)]
        [string[]]$Ports,
        [Parameter(Mandatory)]
        [string]$Protocol
    )

    $destination = Get-GsaNormalizedDestination -Value "$DestinationType`:$DestinationHost"
    $normalizedPorts = ConvertTo-GsaNormalizedPort -Value $Ports
    return "$($destination.Type.ToLowerInvariant())|$($destination.Host)|$($Protocol.ToLowerInvariant())|$($normalizedPorts -join ',')"
}

function Get-GsaTlsCertificateSource {
    [CmdletBinding()]
    param()

    if (-not (Get-GsaBoolean $env:GSA_ENABLE_TLS_INSPECTION)) { return 'Off' }
    $source = Get-GsaEnvironmentValue -Name 'GSA_TLS_CERTIFICATE_SOURCE'
    if (-not $source -and $env:GSA_KEY_VAULT_ID) {
        throw 'An existing TLS foundation was detected. Select CustomerManaged explicitly to continue using it, or disable template TLS automation to retain the existing configuration.'
    }
    if (-not $source) { return 'MicrosoftManaged' }
    if ($source -notin 'MicrosoftManaged', 'CustomerManaged') {
        throw 'GSA_TLS_CERTIFICATE_SOURCE must be MicrosoftManaged or CustomerManaged.'
    }
    return $source
}

Export-ModuleMember -Function @(
    'Get-GsaTlsCertificateSource'
    'Assert-GsaAzureTenantBinding',
    'Assert-GsaTenantBinding',
    'Assert-GsaPreviewGate',
    'Assert-GsaCloudCapability',
    'Connect-GsaGraph',
    'Get-GsaBoolean',
    'Get-GsaCloudCapability',
    'Get-GsaEnvironmentValue',
    'Get-GsaGraphEndpoint',
    'Get-GsaGraphCollection',
    'Get-GsaList',
    'Get-GsaNetworkAddress',
    'Get-GsaNormalizedDestination',
    'ConvertTo-GsaNormalizedPort',
    'Get-GsaPlainTextToken',
    'Get-GsaSegmentKey'
)
