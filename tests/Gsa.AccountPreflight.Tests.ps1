#Requires -Version 7.6

BeforeAll {
    $script:previousBetaAcceptance = $env:GSA_ACCEPT_GRAPH_BETA_TERMS
    $env:GSA_ACCEPT_GRAPH_BETA_TERMS = 'true'
    function global:Get-MgContext { [CmdletBinding()] param() }
    function global:Connect-MgGraph {
        [CmdletBinding()]
        param([string[]]$Scopes, $Environment, $TenantId, $ContextScope, $LoginHint, [switch]$NoWelcome)
        throw 'Unexpected connection'
    }
    function global:Invoke-MgGraphRequest { [CmdletBinding()] param($Method, $Uri, $OutputType); $null = $Method, $Uri, $OutputType }
    Import-Module (Join-Path $PSScriptRoot '../scripts/modules/Gsa.Common.psm1') -Force
    $script:tenant = '11111111-1111-1111-1111-111111111111'
    $script:account = 'operator@example.com'
    $script:scopes = @('NetworkAccess.Read.All')
    function global:New-Context {
        param([string]$TenantId=$script:tenant, [string]$Account=$script:account,
        [string]$AuthType='Delegated', [string]$ContextScope='Process', [string[]]$Scopes=$script:scopes)
        [pscustomobject]@{ TenantId=$TenantId; Environment='Global'; Account=$Account; AuthType=$AuthType; TokenCredentialType='InteractiveBrowser'; ContextScope=$ContextScope; Scopes=$Scopes }
    }
}

AfterAll {
    $env:GSA_ACCEPT_GRAPH_BETA_TERMS = $script:previousBetaAcceptance
    Remove-Item Function:\global:Get-MgContext, Function:\global:Connect-MgGraph, Function:\global:Invoke-MgGraphRequest, Function:\global:New-Context -ErrorAction SilentlyContinue
}

Describe 'GSA delegated Graph account and usability preflight' {
    BeforeEach {
        Mock -ModuleName Gsa.Common Connect-MgGraph { throw 'Unexpected connection attempt' }
        Mock -ModuleName Gsa.Common Invoke-MgGraphRequest { throw 'Unexpected Graph request' }
        Mock -ModuleName Gsa.Common Invoke-MgGraphRequest {
            [pscustomobject]@{ value = @(); '@odata.nextLink' = 'https://unexpected.invalid/' }
        } -ParameterFilter { $Method -ceq 'GET' -and $Uri -ceq '/beta/networkAccess/forwardingProfiles' -and $OutputType -ceq 'PSObject' }
        Mock -ModuleName Gsa.Common Get-MgContext { New-Context }
    }

    It 'requires beta acceptance before inspecting context, login or the fixed read' {
        $env:GSA_ACCEPT_GRAPH_BETA_TERMS = 'false'
        try {
            { Connect-GsaGraph -Scopes $scopes -TenantId $tenant -ExpectedAccount $account -AllowInteractive:$true } |
                Should -Throw '*GSA_ACCEPT_GRAPH_BETA_TERMS*'
            Should -Invoke -ModuleName Gsa.Common Get-MgContext -Times 0 -Exactly
            Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
            Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 0 -Exactly
        } finally {
            $env:GSA_ACCEPT_GRAPH_BETA_TERMS = 'true'
        }
    }

    It 'rejects a missing or malformed expected UPN before inspecting context or Graph' -TestCases @(
        @{ Value = $null }
        @{ Value = '' }
        @{ Value = 'operator' }
        @{ Value = 'operator example.com' }
    ) {
        param($Value)
        $expectedAccount = [string]$Value
        { Connect-GsaGraph -Scopes $scopes -Environment Global -TenantId $tenant -ExpectedAccount $expectedAccount } | Should -Throw '*ExpectedAccount*'
        Should -Invoke -ModuleName Gsa.Common Get-MgContext -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 0 -Exactly
    }

    It 'reuses a matching delegated <Scope> context and performs exactly one fixed probe' -TestCases @(
        @{ Scope = 'Process' }
        @{ Scope = 'CurrentUser' }
    ) {
        param($Scope)
        $script:testContext = New-Context -ContextScope $Scope
        Mock -ModuleName Gsa.Common Get-MgContext { $script:testContext }
        { Connect-GsaGraph -Scopes $scopes -Environment Global -TenantId $tenant -ExpectedAccount $account } |
            Should -Throw '*interactive authentication is not authorized*'
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 0 -Exactly

        $result = @(Connect-GsaGraph -Scopes $scopes -Environment Global -TenantId $tenant -ExpectedAccount $account -AllowInteractive:$true)
        $result.Count | Should -Be 1
        [object]::ReferenceEquals($result[0], $script:testContext) | Should -BeTrue
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 1 -Exactly
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter { $Method -eq 'GET' -and $Uri -eq '/beta/networkAccess/forwardingProfiles' }
    }

    It 'rejects a wrong account before login or probe' {
        $script:testContext = [pscustomobject]@{ TenantId=$tenant; Environment='Global'; Account='other@example.com'; AuthType='Delegated'; TokenCredentialType='InteractiveBrowser'; ContextScope='Process'; Scopes=$scopes }
        Mock -ModuleName Gsa.Common Get-MgContext { $script:testContext }
        { Connect-GsaGraph -Scopes $scopes -Environment Global -TenantId $tenant -ExpectedAccount $account -AllowInteractive:$true } | Should -Throw
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 0 -Exactly
    }

    It 'rejects an app-only context before login or probe' {
        $script:testContext = [pscustomobject]@{ TenantId=$tenant; Environment='Global'; Account=$account; AuthType='AppOnly'; TokenCredentialType='InteractiveBrowser'; ContextScope='Process'; Scopes=$scopes }
        Mock -ModuleName Gsa.Common Get-MgContext { $script:testContext }
        { Connect-GsaGraph -Scopes $scopes -Environment Global -TenantId $tenant -ExpectedAccount $account -AllowInteractive:$true } | Should -Throw
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 0 -Exactly
    }

    It 'denies missing context without interactive authorization' {
        Mock -ModuleName Gsa.Common Get-MgContext { $null }
        { Connect-GsaGraph -Scopes $scopes -Environment Global -TenantId $tenant -ExpectedAccount $account } | Should -Throw '*interactive authentication is not authorized*'
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
    }

    It 'uses one normal connection and validates the fresh <Credential> result' -ForEach @(
        @{ Credential = 'InteractiveBrowser' }
        @{ Credential = 'DeviceCode' }
    ) {
        $script:fresh = New-Context -Scopes @('Policy.Read.All', 'NetworkAccess.Read.All')
        $script:fresh.Environment = 'USGov'
        $script:fresh.TokenCredentialType = $Credential
        $script:reads = 0
        Mock -ModuleName Gsa.Common Get-MgContext { if (++$script:reads -eq 2) { $script:fresh } }
        Mock -ModuleName Gsa.Common Connect-MgGraph {
            'CANARY'
            Write-Warning 'CANARY'
            Write-Information 'CANARY'
            [pscustomobject]@{ detail = 'CANARY' }
        }
        $result = @(Connect-GsaGraph -TenantId "{$tenant}" -ExpectedAccount "  $account " -Environment usgov -AllowInteractive:$true -Scopes @(
            'NetworkAccess.Read.All', 'Policy.Read.All'
        ) *>&1)
        $result.Count | Should -Be 1
        [object]::ReferenceEquals($result[0], $script:fresh) | Should -BeTrue
        Should -Invoke -ModuleName Gsa.Common Get-MgContext -Times 2 -Exactly
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 1 -Exactly
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 1 -Exactly -ParameterFilter {
            $LoginHint -ceq 'operator@example.com' -and $TenantId -ceq '11111111-1111-1111-1111-111111111111' -and
            $Environment -ceq 'USGov' -and $ContextScope -ceq 'Process' -and $NoWelcome -and
            ($Scopes -join ',') -ceq 'NetworkAccess.Read.All,Policy.Read.All'
        }
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 1 -Exactly
    }

    It 'refuses malformed requested scopes before login or inspection' -ForEach @(
        @{ Bad = ' ' }
        @{ Bad = 'NetworkAccess.Read.All,Other.Scope' }
        @{ Bad = 'NetworkAccess.Read.All Other.Scope' }
    ) {
        { Connect-GsaGraph -Scopes @($Bad) -TenantId $tenant -ExpectedAccount $account -AllowInteractive:$true } | Should -Throw
        Should -Invoke -ModuleName Gsa.Common Get-MgContext -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 0 -Exactly
    }

    It 'never replaces a false or unreadable context' -ForEach @(@{ Fault = $false }, @{ Fault = $true }) {
        $script:fault = $Fault
        Mock -ModuleName Gsa.Common Get-MgContext { if ($script:fault) { throw 'CANARY' }; $false }
        { Connect-GsaGraph -Scopes $scopes -TenantId $tenant -ExpectedAccount $account -AllowInteractive:$true } |
            Should -Throw 'Microsoft Graph context validation failed.'
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 0 -Exactly
    }

    It 'rejects fresh <Field> mismatch or failure before dispatch without a second login' -ForEach @(
        @{ Field = 'Account'; Value = 'other@example.com' }
        @{ Field = 'TenantId'; Value = '22222222-2222-2222-2222-222222222222' }
        @{ Field = 'Environment'; Value = 'China' }
        @{ Field = 'AuthType'; Value = 'AppOnly' }
        @{ Field = 'AuthType'; Value = 'Unknown' }
        @{ Field = 'TokenCredentialType'; Value = 'Unknown' }
        @{ Field = 'TokenCredentialType'; Value = @('DeviceCode') }
        @{ Field = 'ContextScope'; Value = 'CurrentUser' }
        @{ Field = 'ContextScope'; Value = 'Unknown' }
        @{ Field = 'Scopes'; Value = @('Other.Scope') }
        @{ Field = 'Scopes'; Value = 'NetworkAccess.Read.All' }
        @{ Field = 'Scopes'; Value = @('NetworkAccess.Read.All', 1) }
        @{ Field = 'missing' }
        @{ Field = 'loginError' }
        @{ Field = 'readError' }
    ) {
        $script:failure = $Field
        $script:reads = 0
        $script:fresh = New-Context
        if ($script:fresh.PSObject.Properties[$Field]) { $script:fresh.$Field = $Value }
        Mock -ModuleName Gsa.Common Get-MgContext {
            if (++$script:reads -eq 1) { return }
            if ($script:failure -eq 'readError') { throw 'CANARY' }
            if ($script:failure -ne 'missing') { $script:fresh }
        }
        Mock -ModuleName Gsa.Common Connect-MgGraph { if ($script:failure -eq 'loginError') { throw 'CANARY' } }
        $message = try {
            Connect-GsaGraph -Scopes $scopes -TenantId $tenant -ExpectedAccount $account -AllowInteractive:$true
        } catch { $_.Exception.Message }
        $message | Should -Match 'validation failed|does not match|lacks required scopes|session verification failed'
        $message | Should -Not -Match 'CANARY|example.com|11111111|22222222'
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 1 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 0 -Exactly
    }

    It 'fails after a probe error without retrying login' {
        Mock -ModuleName Gsa.Common Invoke-MgGraphRequest { throw [System.Exception]::new('provider detail CANARY') } -ParameterFilter {
            $Method -ceq 'GET' -and $Uri -ceq '/beta/networkAccess/forwardingProfiles'
        }
        { Connect-GsaGraph -Scopes $scopes -Environment Global -TenantId $tenant -ExpectedAccount $account -AllowInteractive:$true } | Should -Throw '*read-only usability probe*'
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 1 -Exactly
    }

    It 'rejects a malformed cached <Field> before login or probe' -TestCases @(
        @{ Field = 'AuthType'; Value = 'Unknown' }
        @{ Field = 'TokenCredentialType'; Value = 'DeviceCode' }
        @{ Field = 'TokenCredentialType'; Value = 'Unknown' }
        @{ Field = 'TokenCredentialType'; Value = '' }
        @{ Field = 'ContextScope'; Value = 'Unknown' }
        @{ Field = 'ContextScope'; Value = '' }
        @{ Field = 'Account'; Value = '' }
        @{ Field = 'Account'; Value = "oper$([char]0x00AD)ator@example.com" }
        @{ Field = 'Account'; Value = @('operator@example.com') }
        @{ Field = 'TenantId'; Value = @('11111111-1111-1111-1111-111111111111') }
        @{ Field = 'Environment'; Value = @('Global') }
        @{ Field = 'TokenCredentialType'; Value = "Interactive$([char]0x00AD)Browser" }
        @{ Field = 'ContextScope'; Value = @('CurrentUser') }
        @{ Field = 'Scopes'; Value = @(@{ name = 'NetworkAccess.Read.All' }) }
    ) {
        param($Field, $Value)
        $script:testContext = New-Context
        $script:testContext.$Field = $Value
        Mock -ModuleName Gsa.Common Get-MgContext { $script:testContext }
        { Connect-GsaGraph -Scopes $scopes -TenantId $tenant -ExpectedAccount $account -AllowInteractive:$true } | Should -Throw
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 0 -Exactly
    }

    It 'rejects an unlabelled credential before login and probe' {
        $script:testContext = New-Context
        $script:testContext.PSObject.Properties.Remove('TokenCredentialType')
        Mock -ModuleName Gsa.Common Get-MgContext { $script:testContext }
        { Connect-GsaGraph -Scopes $scopes -TenantId $tenant -ExpectedAccount $account } | Should -Throw '*context validation failed*'
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 0 -Exactly
    }

    It 'denies scope expansion even with authorization to reuse the session interactively' {
        $script:testContext = New-Context -Scopes @("NetworkAccess.Read$([char]0x00AD).All")
        Mock -ModuleName Gsa.Common Get-MgContext { $script:testContext }
        { Connect-GsaGraph -Scopes $scopes -TenantId $tenant -ExpectedAccount $account -AllowInteractive:$true } |
            Should -Throw '*existing Microsoft Graph session lacks required scopes*'
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 0 -Exactly
    }

    It 'denies scope expansion without explicit interactive authorization' {
        $script:testContext = New-Context -Scopes @('Other.Scope')
        Mock -ModuleName Gsa.Common Get-MgContext { $script:testContext }
        { Connect-GsaGraph -Scopes $scopes -TenantId $tenant -ExpectedAccount $account } | Should -Throw
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
        Should -Invoke -ModuleName Gsa.Common Invoke-MgGraphRequest -Times 0 -Exactly
    }
}

Describe 'Maintained GSA delegated Graph entry points' {
    BeforeAll {
        Copy-Item (Join-Path $PSScriptRoot '../scripts') -Destination $TestDrive -Recurse
        Copy-Item (Join-Path $PSScriptRoot 'fixtures') -Destination $TestDrive -Recurse
        $state = New-Item -ItemType Directory -Path (Join-Path $TestDrive '.azure/fixture') -Force
        $manifest = Get-Content (Join-Path $TestDrive 'fixtures/cleanup-manifest.json') -Raw | ConvertFrom-Json
        $manifest.resources = @($manifest.resources | Where-Object key -EQ 'forwardingProfile:internet')
        $manifest | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $state.FullName 'gsa-state.json')
        Set-Content -LiteralPath (Join-Path $TestDrive 'reviewed-plan.json') -Value '{"planId":"fixture"}'
        $fixture = Join-Path $PSScriptRoot 'helpers/Invoke-GsaDelegatedBoundaryFixture.ps1'
    }

    It '<Caller> stops at the delegated boundary for <Scenario>' -ForEach @(
        foreach ($caller in 'Get-GsaRemoteNetworkInventory', 'Test-GsaReadiness', 'Invoke-GsaForwardingRecovery',
            'Invoke-PostProvision', 'Invoke-PreDown', 'New-GsaRemoteNetworkPlan') {
            foreach ($scenario in 'denied', 'wrongAccount', 'probeFailure', 'missingContext', 'missingScope',
                'missingDenied', 'freshMismatch', 'freshProbeFailure', 'fallbackProbeFailure',
                'invalidOperator', 'freshMissingScope') {
                @{ Caller = $caller; Scenario = $scenario }
            }
        }
    ) {
        $report = & (Join-Path $PSHOME 'pwsh') -NoProfile -NonInteractive -File $fixture -Root $TestDrive -Caller $Caller -Scenario $Scenario |
            ConvertFrom-Json
        $LASTEXITCODE | Should -Be 0
        $login = $Scenario -in 'missingContext', 'freshMismatch', 'freshProbeFailure', 'fallbackProbeFailure', 'freshMissingScope'
        $reads = if ($Scenario -eq 'invalidOperator') { 0 } elseif ($login) { 2 } else { 1 }
        $report.ContextReads | Should -Be $reads -Because $report.Failure
        $report.Connects | Should -Be ([int]$login)
        $report.SelectorsValid | Should -BeTrue
        $report.Failure | Should -Not -Match 'CANARY|example.com'
        switch ($Scenario) {
            { $_ -in 'denied', 'missingDenied' } {
                $report.Failure | Should -BeLike '*interactive authentication is not authorized*'
                $report.Requests.Count | Should -Be 0
            }
            { $_ -in 'wrongAccount', 'freshMismatch', 'missingContext' } {
                $report.Failure | Should -BeExactly 'Microsoft Graph context validation failed.'
                $report.Requests.Count | Should -Be 0
            }
            'invalidOperator' {
                $report.Failure | Should -BeExactly 'ExpectedAccount must be a nonempty user principal name.'
                $report.Requests.Count | Should -Be 0
            }
            { $_ -in 'missingScope', 'freshMissingScope' } {
                $report.Failure | Should -BeLike '*existing Microsoft Graph session lacks required scopes*'
                $report.Requests.Count | Should -Be 0
            }
            { $_ -in 'probeFailure', 'freshProbeFailure', 'fallbackProbeFailure' } {
                $report.Failure | Should -BeExactly 'The Microsoft Graph delegated session failed the read-only usability probe.'
                $report.Requests.Count | Should -Be 1
                $report.Requests[0] | Should -BeExactly 'GET /beta/networkAccess/forwardingProfiles PSObject'
            }
        }
    }
}
