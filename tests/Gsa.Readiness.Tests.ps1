BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\scripts\modules\Gsa.Readiness.psm1') -Force
    $fixturePath = Join-Path $PSScriptRoot 'fixtures'
    $connectors = Get-Content (Join-Path $fixturePath 'connectors.json') -Raw | ConvertFrom-Json -Depth 20
    $certificates = Get-Content (Join-Path $fixturePath 'certificates.json') -Raw | ConvertFrom-Json -Depth 20
    $traffic = Get-Content (Join-Path $fixturePath 'microsoft-traffic.json') -Raw | ConvertFrom-Json -Depth 20
    $deployments = Get-Content (Join-Path $fixturePath 'deployments.json') -Raw | ConvertFrom-Json -Depth 20
    $skus = Get-Content (Join-Path $fixturePath 'subscribed-skus.json') -Raw | ConvertFrom-Json -Depth 20
}

Describe 'GSA readiness response contracts' {
    It 'reports an empty <parameter> collection without treating it as success' -ForEach @(
        @{ command='Test-GsaLicenseIndicator'; parameter='SubscribedSkus'; status='Warning'; classification='unknownTransitional' },
        @{ command='Test-GsaDirectoryRoleIndicator'; parameter='Memberships'; status='Warning'; classification='unknownTransitional' },
        @{ command='Test-GsaConnectorReadiness'; parameter='Connectors'; status='Fail'; classification='missing' },
        @{ command='Test-GsaCertificateReadiness'; parameter='Certificates'; status='Fail'; classification='missing' },
        @{ command='Test-GsaMicrosoftTrafficRule'; parameter='Policies'; status='Warning'; classification='missing' },
        @{ command='Test-GsaDeployment'; parameter='Deployments'; status='Warning'; classification='missing' }
    ) {
        $arguments = @{ $parameter = @() }
        $checks = @(& $command @arguments)
        $checks.Count | Should -Be 1
        $checks[0].Status | Should -Be $status
        $checks[0].Classification | Should -Be $classification
        ($checks | ConvertTo-Json -Depth 10 | ConvertFrom-Json)[0].Status | Should -Be $status
    }

    It 'continues to reject null <parameter> observations' -ForEach @(
        @{ command='Test-GsaLicenseIndicator'; parameter='SubscribedSkus' },
        @{ command='Test-GsaDirectoryRoleIndicator'; parameter='Memberships' },
        @{ command='Test-GsaConnectorReadiness'; parameter='Connectors' },
        @{ command='Test-GsaCertificateReadiness'; parameter='Certificates' },
        @{ command='Test-GsaMicrosoftTrafficRule'; parameter='Policies' },
        @{ command='Test-GsaDeployment'; parameter='Deployments' }
    ) {
        $arguments = @{ $parameter = $null }
        { & $command @arguments } | Should -Throw
    }

    It 'completes the actual readiness report when supported API collections are empty' {
        $root = Split-Path $PSScriptRoot -Parent
        $fixture = Join-Path $PSScriptRoot 'helpers/Invoke-GsaEmptyReadinessFixture.ps1'
        $nativeOutput = & (Get-Process -Id $PID).Path -NoProfile -File $fixture -Root $root -ScratchPath $TestDrive 2>&1
        $LASTEXITCODE | Should -Be 1
        $report = ($nativeOutput | Out-String) | ConvertFrom-Json -Depth 30
        $report.ready | Should -BeFalse
        foreach ($name in @('License indicators', 'Directory role', 'Private Access connector group', 'TLS certificate readiness', 'Microsoft traffic rules', 'Deployment logs')) {
            $check = @($report.checks | Where-Object name -eq $name)
            $check.Count | Should -Be 1
            $check[0].Status | Should -Not -Be 'Pass'
        }
        ($report.checks | Where-Object name -eq 'Private Access connector group').Actual.connectorCount | Should -Be 0
        ($report.checks | Where-Object name -eq 'TLS certificate readiness').Status | Should -Be 'Fail'
        @($report.checks | Where-Object name -eq 'Deployment logs').Count | Should -Be 1
    }

    It 'reports <scenario> from the actual readiness caller' -ForEach @(
        @{ scenario = 'active'; status = 'Pass'; active = 1; ready = $true }
        @{ scenario = 'inactive'; status = 'Fail'; active = 0; ready = $false }
        @{ scenario = 'unknown'; status = 'Warning'; active = 0; ready = $false }
        @{ scenario = 'active-with-transition'; status = 'Warning'; active = 1; ready = $true }
        @{ scenario = 'single-element-array'; status = 'Fail'; active = 0; ready = $false }
        @{ scenario = 'contradictory-array'; status = 'Fail'; active = 0; ready = $false }
        @{ scenario = 'object'; status = 'Fail'; active = 0; ready = $false }
        @{ scenario = 'number'; status = 'Fail'; active = 0; ready = $false }
        @{ scenario = 'missing'; status = 'Fail'; active = 0; ready = $false }
        @{ scenario = 'null'; status = 'Fail'; active = 0; ready = $false }
        @{ scenario = 'empty-status'; status = 'Fail'; active = 0; ready = $false }
        @{ scenario = 'ambiguous'; status = 'Fail'; active = 0; ready = $false }
        @{ scenario = 'ignorable-character'; status = 'Warning'; active = 0; ready = $false }
    ) {
        $root = Split-Path $PSScriptRoot -Parent
        $fixture = Join-Path $PSScriptRoot 'helpers/Invoke-GsaEmptyReadinessFixture.ps1'
        $output = & (Get-Process -Id $PID).Path -NoProfile -File $fixture -Root $root -ScratchPath $TestDrive -ConnectorScenario $scenario 2>&1
        $exit = $LASTEXITCODE
        $report = ($output | Out-String) | ConvertFrom-Json -Depth 30
        $connector = @($report.checks | Where-Object name -eq 'Private Access connector group')
        $connector.Count | Should -Be 1
        $connector[0].status | Should -Be $status
        $connector[0].actual.activeCount | Should -Be $active
        $report.ready | Should -Be $ready
        $exit | Should -Be $(if ($ready) { 0 } else { 1 })
        if ($scenario -in 'unknown', 'active-with-transition') {
            $connector[0].classification | Should -Be 'unknownTransitional'
            $connector[0].actual.unknownStatuses | Should -Contain 'drainingFutureValue'
        }
    }

    It 'distinguishes an uncommitted operation from a stale marker for a committed operation' {
        $pending = [pscustomobject]@{
            operationId = 'operation-id'
            startedAt = '2026-08-11T00:00:00Z'
        }
        $uncommitted = Test-GsaStateTransactionReadiness -Pending $pending -Manifest $null
        $committed = Test-GsaStateTransactionReadiness -Pending $pending -Manifest ([pscustomobject]@{
            operation = [pscustomobject]@{ id = 'operation-id'; status = 'committed' }
        })

        $uncommitted.Classification | Should -Be 'unknownTransitional'
        $uncommitted.Detail | Should -Match 'No matching ownership commit'
        $committed.Classification | Should -Be 'managed'
        $committed.Detail | Should -Match 'Ownership is committed'
    }

    It 'requires at least one active connector' {
        (Test-GsaConnectorReadiness -Connectors $connectors.active -GroupName 'Primary').Status | Should -Be 'Pass'
        $inactive = Test-GsaConnectorReadiness -Connectors $connectors.inactive -GroupName 'Primary'
        $inactive.Status | Should -Be 'Fail'
        $inactive.Classification | Should -Be 'missing'
    }

    It 'preserves unknown connector statuses instead of treating them as inactive' {
        $result = Test-GsaConnectorReadiness -Connectors $connectors.unknown -GroupName 'Primary'

        $result.Status | Should -Be 'Warning'
        $result.Classification | Should -Be 'unknownTransitional'
        $result.Actual.unknownStatuses | Should -Contain 'drainingFutureValue'
    }

    It 'reports certificate expiry and preserves unknown enum values' {
        $results = @(Test-GsaCertificateReadiness -Certificates $certificates.value -Now ([DateTimeOffset]'2026-08-11T00:00:00Z'))

        ($results | Where-Object Name -eq 'TLS certificate: Active CA').Status | Should -Be 'Pass'
        ($results | Where-Object Name -eq 'TLS certificate: Expiring CA').Classification | Should -Be 'changed'
        $future = $results | Where-Object Name -eq 'TLS certificate: Future CA'
        $future.Classification | Should -Be 'unknownTransitional'
        $future.Actual.status | Should -Be 'rotatingFutureValue'
        $future.Actual.futureStatusDetail | Should -Be 'sanitized-value'
    }

    It 'fails expired CRLs and warns before near-term expiry' {
        $expired = Test-GsaCrlReadiness -CrlState ([pscustomobject]@{
            published = $true
            nextUpdate = '2026-08-10T00:00:00Z'
            expectedSha256 = 'A' * 64
            actualSha256 = 'A' * 64
        }) -Now ([DateTimeOffset]'2026-08-11T00:00:00Z')
        $near = Test-GsaCrlReadiness -CrlState ([pscustomobject]@{
            published = $true
            nextUpdate = '2026-08-15T00:00:00Z'
            expectedSha256 = 'A' * 64
            actualSha256 = 'A' * 64
        }) -Now ([DateTimeOffset]'2026-08-11T00:00:00Z')

        $expired.Status | Should -Be 'Fail'
        $expired.Classification | Should -Be 'changed'
        $near.Status | Should -Be 'Warning'
    }

    It 'surfaces Microsoft traffic bypasses and unrecognized rules without overwriting them' {
        $results = @(Test-GsaMicrosoftTrafficRule -Policies $traffic.value)

        ($results | Where-Object ResourceKey -eq 'microsoftTrafficRule:rule-forward').Status | Should -Be 'Pass'
        ($results | Where-Object ResourceKey -eq 'microsoftTrafficRule:rule-bypass').Classification | Should -Be 'changed'
        $future = $results | Where-Object ResourceKey -eq 'microsoftTrafficRule:rule-future'
        $future.Classification | Should -Be 'unknownTransitional'
        $future.Actual.futureField.preserve | Should -BeTrue
    }

    It 'surfaces failed deployments and preserves future deployment stages' {
        $results = @(Test-GsaDeployment -Deployments $deployments.value)

        ($results | Where-Object Name -eq 'Deployment: deployment-failed').Status | Should -Be 'Fail'
        $future = $results | Where-Object Name -eq 'Deployment: deployment-future'
        $future.Classification | Should -Be 'unknownTransitional'
        $future.Actual.status.deploymentStage | Should -Be 'rollingBackFutureValue'
    }

    It 'keeps tenant licensing indicators advisory' {
        $withIndicator = Test-GsaLicenseIndicator -SubscribedSkus $skus.value
        $withoutIndicator = Test-GsaLicenseIndicator -SubscribedSkus @(
            [pscustomobject]@{
                skuPartNumber = 'SANITIZED_OTHER'
                capabilityStatus = 'Enabled'
                servicePlans = @()
            }
        )

        $withIndicator.Status | Should -Be 'Info'
        $withoutIndicator.Status | Should -Be 'Warning'
        $withoutIndicator.Status | Should -Not -Be 'Fail'
        $withoutIndicator.Detail | Should -Match 'cannot prove user assignment'
    }
}
