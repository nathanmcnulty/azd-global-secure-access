#Requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$ScratchPath,
    [string]$ConnectorScenario = "empty"
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $Root 'scripts/modules/Gsa.Common.psm1') -Force
Import-Module (Join-Path $Root 'scripts/modules/Gsa.Readiness.psm1') -Force
function Import-Module { param($Name, [switch]$Force) }
function Get-Module { param([switch]$ListAvailable, $Name) [pscustomobject]@{ Name='FixtureOnly' } }
function Assert-GsaPreviewGate { param($Feature, $Enabled) }
function Get-GsaEnvironmentValue {
    param($Name, $Default)
    switch ($Name) {
        'AZURE_TENANT_ID' { return '11111111-1111-1111-1111-111111111111' }
        'GSA_CONNECTOR_GROUP_ID' { return '22222222-2222-2222-2222-222222222222' }
        'GSA_GRAPH_EXPECTED_ACCOUNT' { return 'operator@example.com' }
        'GSA_GRAPH_ALLOW_INTERACTIVE' { return 'false' }
        default { return $Default }
    }
}
function Get-GsaStatePath { param([switch]$Pending) Join-Path $ScratchPath 'absent-state.json' }
function Read-GsaStateManifest { param($Path) return $null }
function Connect-GsaGraph {
    param($Scopes, $Environment, $TenantId, $ExpectedAccount, [bool]$AllowInteractive)
    if ($TenantId -ne '11111111-1111-1111-1111-111111111111') { throw 'FORBIDDEN_TARGET' }
    if ($ExpectedAccount -cne 'operator@example.com' -or $AllowInteractive) { throw 'FORBIDDEN_GRAPH_ACCOUNT_OPTIONS' }
    [pscustomobject]@{ TenantId=$TenantId; Environment=$Environment; Scopes=$Scopes }
}
function Get-GsaTenantStatus {
    [pscustomobject]@{ onboardingStatus='onboarded'; onboardingErrorMessage='' }
}
$global:gsaEmptyReadinessCollections = [Collections.Generic.List[string]]::new()
function Get-GsaGraphCollection {
    param($Uri, $Headers)
    if ($Uri -notin @(
        '/beta/networkAccess/forwardingProfiles',
        '/beta/networkAccess/forwardingPolicies',
        '/beta/onPremisesPublishingProfiles/applicationProxy/connectorGroups/22222222-2222-2222-2222-222222222222/members',
        '/v1.0/me/transitiveMemberOf?$select=id,displayName',
        '/v1.0/subscribedSkus',
        '/beta/networkAccess/deployments',
        '/beta/networkAccess/tls/externalCertificateAuthorityCertificates'
    )) { throw 'FORBIDDEN_COLLECTION' }
    $global:gsaEmptyReadinessCollections.Add($Uri)
    if ($ConnectorScenario -cne 'empty' -and $Uri -ceq '/beta/networkAccess/forwardingProfiles') {
        foreach ($trafficType in 'm365', 'private', 'internet') {
            [pscustomobject]@{ trafficForwardingType = $trafficType; state = 'enabled'; id = "fixture-$trafficType" }
        }
        return
    }
    if ($Uri.EndsWith('/members', [StringComparison]::Ordinal)) {
        switch ($ConnectorScenario) {
            'active' { return [pscustomobject]@{ status = 'active' } }
            'inactive' { return [pscustomobject]@{ status = 'inactive' } }
            'unknown' { return [pscustomobject]@{ status = 'drainingFutureValue' } }
            'active-with-transition' {
                return @([pscustomobject]@{ status = 'active' }, [pscustomobject]@{ status = 'drainingFutureValue' })
            }
            'single-element-array' { return [pscustomobject]@{ status = @('active') } }
            'contradictory-array' { return [pscustomobject]@{ status = @('active', 'inactive') } }
            'object' { return [pscustomobject]@{ status = [pscustomobject]@{ label = 'active' } } }
            'number' { return [pscustomobject]@{ status = 1 } }
            'missing' { return [pscustomobject]@{ id = 'fixture-connector' } }
            'null' { return [pscustomobject]@{ status = $null } }
            'empty-status' { return [pscustomobject]@{ status = '' } }
            'ambiguous' {
                $member = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
                $member.Add('status', 'active')
                $member.Add('Status', 'inactive')
                return $member
            }
            'ignorable-character' { return [pscustomobject]@{ status = "ac$([char]0x00ad)tive" } }
        }
    }
    return @()
}
function Invoke-MgGraphRequest {
    param($Method, $Uri, $OutputType, $Headers)
    if ($Method -ne 'GET') { throw 'FORBIDDEN_MUTATION' }
    switch ($Uri) {
        '/beta/onPremisesPublishingProfiles/applicationProxy/connectorGroups/22222222-2222-2222-2222-222222222222' { return [pscustomobject]@{ name='Fixture connector group' } }
        '/beta/networkAccess/settings/conditionalAccess' { return [pscustomobject]@{ signalingStatus='disabled' } }
        default { throw 'FORBIDDEN_DISPATCH' }
    }
}
function Connect-MgGraph { throw 'FORBIDDEN_AUTHENTICATION' }
function Connect-AzAccount { throw 'FORBIDDEN_AUTHENTICATION' }
function Publish-GsaCrl { throw 'FORBIDDEN_PUBLICATION' }
function Write-GsaAtomicJson { throw 'FORBIDDEN_WRITE' }
$env:GSA_ENABLE_TLS_INSPECTION = if ($ConnectorScenario -ceq 'empty') { 'true' } else { 'false' }
$env:GSA_ENABLE_INTERNET_BASELINE = 'false'
$global:LASTEXITCODE = 0
& (Join-Path $Root 'scripts/Test-GsaReadiness.ps1') -JsonOnly
$entryExit = $LASTEXITCODE
if ($global:gsaEmptyReadinessCollections.Count -ne $(if ($ConnectorScenario -ceq 'empty') { 7 } else { 6 })) { throw 'INCOMPLETE_FIXTURE' }
exit $entryExit
