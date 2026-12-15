#Requires -Version 7.6

BeforeAll {
    $script:previousBetaAcceptance = $env:GSA_ACCEPT_GRAPH_BETA_TERMS
    $env:GSA_ACCEPT_GRAPH_BETA_TERMS = 'true'
    function global:Get-MgContext { }
    function global:Connect-MgGraph { param($Scopes, $Environment, $TenantId, $ContextScope, [switch]$NoWelcome); $null = $Scopes, $Environment, $TenantId, $ContextScope, $NoWelcome }
    function global:Invoke-MgGraphRequest { param($Method, $Uri, $OutputType); $null = $Method, $Uri, $OutputType }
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

    It 'requires an existing delegated session even with interactive authorization' {
        Mock -ModuleName Gsa.Common Get-MgContext { $null }
        { Connect-GsaGraph -Scopes $scopes -TenantId $tenant -ExpectedAccount $account -AllowInteractive:$true } |
            Should -Throw '*existing delegated Microsoft Graph session*'
        Should -Invoke -ModuleName Gsa.Common Get-MgContext -Times 1 -Exactly
        Should -Invoke -ModuleName Gsa.Common Connect-MgGraph -Times 0 -Exactly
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
            foreach ($scenario in 'denied', 'wrongAccount', 'probeFailure', 'missingContext', 'missingScope') {
                @{ Caller = $caller; Scenario = $scenario }
            }
        }
    ) {
        $report = & (Join-Path $PSHOME 'pwsh') -NoProfile -NonInteractive -File $fixture -Root $TestDrive -Caller $Caller -Scenario $Scenario |
            ConvertFrom-Json
        $LASTEXITCODE | Should -Be 0
        $report.ContextReads | Should -Be 1 -Because $report.Failure
        $report.Connects | Should -Be 0
        switch ($Scenario) {
            'denied' {
                $report.Failure | Should -BeLike '*interactive authentication is not authorized*'
                $report.Requests.Count | Should -Be 0
            }
            'wrongAccount' {
                $report.Failure | Should -BeExactly 'Microsoft Graph context validation failed.'
                $report.Requests.Count | Should -Be 0
            }
            'missingContext' {
                $report.Failure | Should -BeLike '*existing delegated Microsoft Graph session*'
                $report.Requests.Count | Should -Be 0
            }
            'missingScope' {
                $report.Failure | Should -BeLike '*existing Microsoft Graph session lacks required scopes*'
                $report.Requests.Count | Should -Be 0
            }
            'probeFailure' {
                $report.Failure | Should -BeExactly 'The Microsoft Graph delegated session failed the read-only usability probe.'
                $report.Requests.Count | Should -Be 1
                $report.Requests[0] | Should -BeExactly 'GET /beta/networkAccess/forwardingProfiles PSObject'
            }
        }
    }
}
