#Requires -Version 7.6
BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    $fixture = Join-Path $PSScriptRoot 'helpers/Invoke-GsaPreProvisionFixture.ps1'
    function Invoke-PreProvisionFixture {
        param([string[]]$Arguments = @())
        $output = & (Get-Process -Id $PID).Path -NoProfile -File $fixture -Root $root @Arguments 2>&1
        $LASTEXITCODE | Should -Be 0
        $result = ($output | Out-String) | ConvertFrom-Json
        $result.cloudReads | Should -Be 1
        return $result
    }
}

Describe 'Default foundation preprovision gates' {
    It 'accepts the packaged safe defaults without Graph beta acceptance' {
        (Invoke-PreProvisionFixture).failure | Should -BeNullOrEmpty
    }
    It 'resolves a user principal when the optional idtyp claim is absent' {
        $result = Invoke-PreProvisionFixture -Arguments @('-ResolveUserPrincipal')
        $result.failure | Should -BeNullOrEmpty
        $result.principalId | Should -BeExactly '33333333-3333-3333-3333-333333333333'
        $result.principalType | Should -BeExactly 'User'
    }
    It 'accepts absent forwarding selections without Graph beta acceptance' {
        (Invoke-PreProvisionFixture -Arguments @('-EmptyProfiles')).failure | Should -BeNullOrEmpty
    }
    It 'accepts case-insensitive Unchanged forwarding values' {
        (Invoke-PreProvisionFixture -Arguments @('-LowercaseProfiles')).failure | Should -BeNullOrEmpty
    }
    It 'still gates <state> for <profile> on beta acceptance' -TestCases @(
        @{ profile = 'GSA_M365_PROFILE_STATE'; state = 'Enabled' }
        @{ profile = 'GSA_M365_PROFILE_STATE'; state = 'Disabled' }
        @{ profile = 'GSA_PRIVATE_PROFILE_STATE'; state = 'Enabled' }
        @{ profile = 'GSA_PRIVATE_PROFILE_STATE'; state = 'Disabled' }
        @{ profile = 'GSA_INTERNET_PROFILE_STATE'; state = 'Enabled' }
        @{ profile = 'GSA_INTERNET_PROFILE_STATE'; state = 'Disabled' }
    ) {
        param($profile, $state)
        $result = Invoke-PreProvisionFixture -Arguments @('-ProfileName', $profile, '-ProfileState', $state)
        $result.failure | Should -BeLike '*Set GSA_ACCEPT_GRAPH_BETA_TERMS=true*'
    }
    It 'still gates the explicit Graph feature <feature>' -TestCases @(
        @{ feature = 'GSA_ENABLE_TENANT_ONBOARDING' }
        @{ feature = 'GSA_ENABLE_QUICK_ACCESS' }
        @{ feature = 'GSA_ENABLE_PRIVATE_ACCESS_APP' }
        @{ feature = 'GSA_ENABLE_INTERNET_BASELINE' }
    ) {
        param($feature)
        (Invoke-PreProvisionFixture -Arguments @('-FeatureName', $feature)).failure |
            Should -BeLike '*Set GSA_ACCEPT_GRAPH_BETA_TERMS=true*'
    }
    It 'accepts an explicitly beta-approved <state> forwarding selection' -TestCases @(
        @{ state = 'Enabled' }
        @{ state = 'Disabled' }
    ) {
        param($state)
        (Invoke-PreProvisionFixture -Arguments @('-ProfileState', $state, '-AcceptBeta')).failure |
            Should -BeNullOrEmpty
    }
    It 'rejects an invalid forwarding state before treating it as a feature request' {
        $result = Invoke-PreProvisionFixture -Arguments @('-ProfileState', 'not-a-state')
        $result.failure | Should -BeExactly 'GSA_M365_PROFILE_STATE must be Enabled, Disabled, or Unchanged.'
    }
}

Describe 'TLS certificate source' {
    It 'keeps TLS off by default and clears a previous customer foundation selection' {
        $result = Invoke-PreProvisionFixture -Arguments @('-ExistingVault', '-PreviousFoundationSelection')
        $result.failure | Should -BeNullOrEmpty
        $result.customerFoundation | Should -BeExactly 'false'
    }

    It 'defaults a new TLS opt-in to the manual managed certificate path' {
        $result = Invoke-PreProvisionFixture -Arguments @('-FeatureName', 'GSA_ENABLE_TLS_INSPECTION')
        $result.failure | Should -BeNullOrEmpty
        $result.customerFoundation | Should -BeNullOrEmpty
    }

    It 'requires an explicit choice for a legacy TLS environment' {
        $result = Invoke-PreProvisionFixture -Arguments @('-FeatureName', 'GSA_ENABLE_TLS_INSPECTION', '-ExistingVault')
        $result.failure | Should -BeLike '*An existing TLS foundation was detected*'
    }

    It 'rejects an unknown certificate source' {
        $result = Invoke-PreProvisionFixture -Arguments @('-FeatureName', 'GSA_ENABLE_TLS_INSPECTION', '-TlsCertificateSource', 'Unknown')
        $result.failure | Should -BeLike '*must be MicrosoftManaged or CustomerManaged*'
    }

    It 'requires beta acceptance before selecting the customer foundation' {
        $result = Invoke-PreProvisionFixture -Arguments @('-FeatureName', 'GSA_ENABLE_TLS_INSPECTION', '-TlsCertificateSource', 'CustomerManaged')
        $result.failure | Should -BeLike '*Set GSA_ACCEPT_GRAPH_BETA_TERMS=true*'
        $result.customerFoundation | Should -BeNullOrEmpty
    }

    It 'provisions the customer foundation with explicit configuration and beta acceptance' {
        $result = Invoke-PreProvisionFixture -Arguments @('-FeatureName', 'GSA_ENABLE_TLS_INSPECTION', '-TlsCertificateSource', 'CustomerManaged', '-ExistingVault', '-AcceptBeta')
        $result.failure | Should -BeNullOrEmpty
        $result.customerFoundation | Should -BeExactly 'true'
    }
}
