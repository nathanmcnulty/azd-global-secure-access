#Requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$Caller,
    [Parameter(Mandatory)][ValidateSet('denied', 'wrongAccount', 'probeFailure', 'missingContext', 'missingScope',
        'missingDenied', 'freshMismatch', 'freshProbeFailure', 'fallbackProbeFailure',
        'invalidOperator', 'freshMissingScope')][string]$Scenario
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# This process executes the real scripts and modules. Only external providers are inert.
Get-ChildItem Env: | Where-Object Name -Match '^(GSA_|AZURE_)' | ForEach-Object {
    Remove-Item -LiteralPath "Env:$($_.Name)"
}
$env:AZURE_ENV_NAME = 'fixture'
$env:AZURE_SUBSCRIPTION_ID = '00000000-0000-0000-0000-000000000001'
$env:AZURE_TENANT_ID = '00000000-0000-0000-0000-000000000002'
$env:GSA_ACCEPT_GRAPH_BETA_TERMS = 'true'
$env:GSA_ENABLE_TENANT_ONBOARDING = 'true'
$env:GSA_PREDOWN_LIVE_GRAPH_READS = 'true'
$env:GSA_GRAPH_EXPECTED_ACCOUNT = if ($Scenario -eq 'invalidOperator') { 'invalid' } else { 'operator@example.com' }
# A profile default must not select a different sign-in method.
$PSDefaultParameterValues['Connect-MgGraph:UseDeviceCode'] = $true
$env:GSA_GRAPH_ALLOW_INTERACTIVE = if ($Scenario -in 'denied', 'missingDenied') { 'false' } else { 'true' }

$global:gsaFixtureScenario = $Scenario
$global:selectorsValid = $true
$global:fixtureScopes = @(switch ($Caller) {
    'Get-GsaRemoteNetworkInventory' { 'NetworkAccess.Read.All', 'Policy.Read.All', 'LicenseAssignment.Read.All' }
    'Test-GsaReadiness' { 'NetworkAccess.Read.All', 'NetworkAccessPolicy.Read.All', 'User.Read' }
    'Invoke-GsaForwardingRecovery' { 'NetworkAccess.ReadWrite.All' }
    'Invoke-PostProvision' { 'NetworkAccess.ReadWrite.All', 'NetworkAccessPolicy.Read.All' }
    'Invoke-PreDown' { 'NetworkAccess.Read.All', 'NetworkAccessPolicy.Read.All', 'Policy.Read.All', 'Directory.Read.All', 'DeviceManagementConfiguration.Read.All' }
    'New-GsaRemoteNetworkPlan' { 'NetworkAccess.ReadWrite.All', 'LicenseAssignment.Read.All' }
})
$global:contextReads = 0
$global:connects = 0
$global:requests = [System.Collections.Generic.List[string]]::new()

function Get-Module {
    param([switch]$ListAvailable, [string]$Name)
    if (-not $ListAvailable -or $Name -cne 'Microsoft.Graph.Authentication') {
        throw 'Unexpected module inspection'
    }
    [pscustomobject]@{ Name = $Name }
}

function global:Get-MgContext {
    [CmdletBinding()]
    param()

    $global:contextReads++
    if ($global:gsaFixtureScenario -in 'missingContext', 'missingDenied') { return }
    if ($global:gsaFixtureScenario -in 'freshMismatch', 'freshProbeFailure', 'fallbackProbeFailure', 'freshMissingScope' -and $global:connects -eq 0) { return }
    [pscustomobject]@{
        TenantId            = $env:AZURE_TENANT_ID
        Environment         = 'Global'
        AuthType            = 'Delegated'
        TokenCredentialType = if ($global:gsaFixtureScenario -eq 'fallbackProbeFailure') { 'DeviceCode' } else { 'InteractiveBrowser' }
        ContextScope        = if ($global:connects) { 'Process' } else { 'CurrentUser' }
        Account             = if ($global:gsaFixtureScenario -in 'wrongAccount', 'freshMismatch') { 'other@example.com' } else { 'operator@example.com' }
        Scopes              = if ($global:gsaFixtureScenario -in 'missingScope', 'freshMissingScope') { ,@('Other.Scope') } else { @(
            'NetworkAccess.Read.All', 'NetworkAccess.ReadWrite.All', 'NetworkAccessPolicy.Read.All',
            'Policy.Read.All', 'LicenseAssignment.Read.All', 'User.Read', 'Directory.Read.All',
            'DeviceManagementConfiguration.Read.All'
        ) }
    }
}

function global:Connect-MgGraph {
    [CmdletBinding()]
    param([string[]]$Scopes, [string]$LoginHint, [string]$Environment, [string]$TenantId, [string]$ContextScope, [switch]$NoWelcome, [switch]$UseDeviceCode)
    $global:connects++
    if ($global:contextReads -ne 1 -or $global:connects -ne 1 -or $global:requests.Count -or
        $LoginHint -cne 'operator@example.com' -or $TenantId -cne $env:AZURE_TENANT_ID -or
        $Environment -cne 'Global' -or $ContextScope -cne 'Process' -or -not $NoWelcome -or $UseDeviceCode -or
        ($Scopes -join ',') -cne ($global:fixtureScopes -join ',')) {
        $global:selectorsValid = $false
        throw 'Unexpected connection selectors'
    }
}

function global:Invoke-MgGraphRequest {
    [CmdletBinding()]
    param([string]$Method, [string]$Uri, [string]$OutputType)

    $global:requests.Add("$Method $Uri $OutputType")
    if ($global:gsaFixtureScenario -notin 'probeFailure', 'freshProbeFailure', 'fallbackProbeFailure' -or $global:requests.Count -ne 1 -or
        $Method -cne 'GET' -or $Uri -cne '/beta/networkAccess/forwardingProfiles' -or $OutputType -cne 'PSObject') {
        throw 'Unexpected request'
    }
    throw 'Inert request-time credential failure CANARY'
}

function az {
    if (($args -join ' ') -cne "account show --subscription $env:AZURE_SUBSCRIPTION_ID --output json --only-show-errors") {
        throw 'Unexpected Azure CLI invocation'
    }
    $global:LASTEXITCODE = 0
    @{ id = $env:AZURE_SUBSCRIPTION_ID; tenantId = $env:AZURE_TENANT_ID } | ConvertTo-Json -Compress
}

function global:Connect-AzAccount { throw 'Unexpected Azure authentication' }
function global:Get-AzAccessToken { throw 'Unexpected Azure credential request' }
function global:Invoke-WebRequest { throw 'Unexpected web request' }
function global:Invoke-RestMethod { throw 'Unexpected REST request' }

$parameters = @{}
if ($Caller -eq 'New-GsaRemoteNetworkPlan') {
    $parameters = @{
        ConfigurationPath = Join-Path $Root 'fixtures/remote-network-desired.json'
        InventoryPath     = Join-Path $Root 'fixtures/remote-network-inventory.json'
        PlanPath          = Join-Path $Root 'reviewed-plan.json'
        AcknowledgePlanId = 'fixture'
        PreSharedKey      = [securestring]::new()
    }
}
$failure = try {
    & (Join-Path $Root "scripts/$Caller.ps1") @parameters | Out-Null
    'Caller unexpectedly returned'
} catch {
    $_.Exception.Message
}

[pscustomobject]@{
    Failure      = $failure
    ContextReads = $global:contextReads
    Connects     = $global:connects
    SelectorsValid = $global:selectorsValid
    Requests     = $global:requests.ToArray()
} | ConvertTo-Json -Compress
