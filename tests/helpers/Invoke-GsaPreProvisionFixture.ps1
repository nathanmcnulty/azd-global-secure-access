#Requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Root,
    [string]$ProfileName = 'GSA_M365_PROFILE_STATE',
    [string]$ProfileState = 'Unchanged',
    [string]$FeatureName,
    [switch]$EmptyProfiles,
    [switch]$LowercaseProfiles,
    [switch]$AcceptBeta,
    [switch]$ResolveUserPrincipal,
    [string]$TlsCertificateSource,
    [switch]$ExistingVault,
    [switch]$PreviousFoundationSelection
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Isolate the real hook from inherited configuration and external CLI calls.
foreach ($variable in @(Get-ChildItem Env:GSA_*)) {
    Remove-Item -LiteralPath "Env:$($variable.Name)"
}
foreach ($line in Get-Content (Join-Path $Root 'samples/azd-safe-poc.env')) {
    if ($line -match '^([A-Z][A-Z0-9_]+)="([^"]*)"$') {
        [Environment]::SetEnvironmentVariable($matches[1], $matches[2])
    }
}
$env:AZURE_ENV_NAME = 'fixture'
$env:AZURE_LOCATION = 'eastus'
$env:AZURE_RESOURCE_GROUP = 'rg-fixture'
$env:AZURE_PRINCIPAL_ID = '33333333-3333-3333-3333-333333333333'
$env:AZURE_PRINCIPAL_TYPE = 'User'
if ($ResolveUserPrincipal) {
    $env:AZURE_PRINCIPAL_ID = $null
    $env:AZURE_PRINCIPAL_TYPE = $null
}
$env:AZURE_CLOUD_NAME = 'AzureCloud'
$env:GSA_GRAPH_ENVIRONMENT = 'Global'
$env:GSA_ORGANIZATION_NAME = 'Fixture'
foreach ($name in @('GSA_M365_PROFILE_STATE', 'GSA_PRIVATE_PROFILE_STATE', 'GSA_INTERNET_PROFILE_STATE')) {
    if ($EmptyProfiles) { [Environment]::SetEnvironmentVariable($name, '') }
    elseif ($LowercaseProfiles) { [Environment]::SetEnvironmentVariable($name, 'unchanged') }
}
if (-not $EmptyProfiles -and -not $LowercaseProfiles) {
    [Environment]::SetEnvironmentVariable($ProfileName, $ProfileState)
}
if ($FeatureName) { [Environment]::SetEnvironmentVariable($FeatureName, 'true') }
if ($TlsCertificateSource) { $env:GSA_TLS_CERTIFICATE_SOURCE = $TlsCertificateSource }
if ($ExistingVault) { $env:GSA_KEY_VAULT_ID = '/subscriptions/fixture/resourceGroups/rg-fixture/providers/Microsoft.KeyVault/vaults/fixture' }
if ($PreviousFoundationSelection) { $env:GSA_DEPLOY_CUSTOMER_TLS_FOUNDATION = 'true' }
if ($AcceptBeta) { $env:GSA_ACCEPT_GRAPH_BETA_TERMS = 'true' }

$global:gsaPreProvisionFixtureCloudReads = 0
function az {
    param([Parameter(ValueFromRemainingArguments)][object[]]$Arguments)
    if ($ResolveUserPrincipal -and $Arguments[0] -ceq 'account' -and $Arguments[1] -ceq 'get-access-token') {
        $fixtureClaims = '{"oid":"33333333-3333-3333-3333-333333333333"}'
        $encodedClaims = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($fixtureClaims)).TrimEnd('=')
        $global:LASTEXITCODE = 0
        return "fixture.$encodedClaims.fixture"
    }
    if ($Arguments.Count -ne 6 -or $Arguments[0] -cne 'cloud' -or $Arguments[1] -cne 'show') {
        throw 'Unexpected external Azure command in preprovision fixture.'
    }
    $global:gsaPreProvisionFixtureCloudReads++
    $global:LASTEXITCODE = 0
    '{"name":"AzureCloud","resourceManager":"https://management.azure.com/"}'
}
function azd {
    param([Parameter(ValueFromRemainingArguments)][object[]]$Arguments)
    if ($ResolveUserPrincipal -and $Arguments.Count -eq 4 -and $Arguments[0] -ceq 'env' -and
        $Arguments[1] -ceq 'set' -and $Arguments[2] -cin 'AZURE_PRINCIPAL_ID', 'AZURE_PRINCIPAL_TYPE') {
        $global:LASTEXITCODE = 0
        return
    }
    if ($Arguments.Count -eq 4 -and $Arguments[0] -ceq 'env' -and $Arguments[1] -ceq 'set' -and
        $Arguments[2] -ceq 'GSA_DEPLOY_CUSTOMER_TLS_FOUNDATION' -and $Arguments[3] -cin 'true', 'false') {
        $global:LASTEXITCODE = 0
        return
    }
    throw 'Unexpected environment mutation in preprovision fixture.'
}

$failure = $null
try { & (Join-Path $Root 'scripts/Invoke-PreProvision.ps1') *>&1 | Out-Null }
catch { $failure = $_.Exception.Message }
[pscustomobject]@{ failure = $failure; cloudReads = $global:gsaPreProvisionFixtureCloudReads; principalId = $env:AZURE_PRINCIPAL_ID; principalType = $env:AZURE_PRINCIPAL_TYPE; customerFoundation = $env:GSA_DEPLOY_CUSTOMER_TLS_FOUNDATION } | ConvertTo-Json -Compress
