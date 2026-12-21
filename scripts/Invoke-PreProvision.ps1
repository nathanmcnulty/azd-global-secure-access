#Requires -Version 7.6

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'modules\Gsa.Common.psm1') -Force

function Initialize-AzdEnvironmentValue {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Value
    )

    if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($Name))) {
        & azd env set $Name $Value | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to set azd environment value '$Name'."
        }
        [Environment]::SetEnvironmentVariable($Name, $Value)
        Write-Information "Set $Name=$Value" -InformationAction Continue
    }
}

function Get-AzurePrincipal {
    $accessToken = & az account get-access-token --resource https://management.azure.com/ --query accessToken --output tsv
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($accessToken)) {
        throw 'Unable to obtain an Azure management token. Run az login and azd auth login.'
    }
    $payload = $accessToken.Split('.')[1].Replace('-', '+').Replace('_', '/')
    switch ($payload.Length % 4) {
        2 { $payload += '==' }
        3 { $payload += '=' }
    }
    $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json
    if (-not $claims.PSObject.Properties['oid'] -or -not $claims.oid) {
        throw 'The Azure token has no oid claim.'
    }
    return [pscustomobject]@{
        Id   = $claims.oid
        Type = if ($claims.PSObject.Properties['idtyp'] -and $claims.idtyp -eq 'app') { 'ServicePrincipal' } else { 'User' }
    }
}

if (-not (Get-Command azd -ErrorAction SilentlyContinue)) {
    throw 'Azure Developer CLI (azd) is required.'
}
if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
    throw 'Azure CLI is required to resolve the deployment principal.'
}

$cloud = & az cloud show --query '{name:name,resourceManager:endpoints.resourceManager}' --output json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or -not $cloud.name -or -not $cloud.resourceManager) {
    throw 'Unable to resolve the active Azure CLI cloud and Resource Manager endpoint.'
}
$baseCapability = Get-GsaCloudCapability -AzureCloud $cloud.name
if ($baseCapability.ArmEndpoint -and $cloud.resourceManager.TrimEnd('/') -ne $baseCapability.ArmEndpoint.TrimEnd('/')) {
    throw "Azure CLI cloud '$($cloud.name)' returned Resource Manager endpoint '$($cloud.resourceManager)' instead of '$($baseCapability.ArmEndpoint)'."
}

$environmentName = Get-GsaEnvironmentValue -Name 'AZURE_ENV_NAME' -Required
Initialize-AzdEnvironmentValue -Name 'AZURE_CLOUD_NAME' -Value $cloud.name
if ([string]::IsNullOrWhiteSpace($env:GSA_GRAPH_ENVIRONMENT)) {
    switch ($cloud.name) {
        'AzureCloud' { Initialize-AzdEnvironmentValue -Name 'GSA_GRAPH_ENVIRONMENT' -Value 'Global' }
        'AzureChinaCloud' { Initialize-AzdEnvironmentValue -Name 'GSA_GRAPH_ENVIRONMENT' -Value 'China' }
    }
}
Initialize-AzdEnvironmentValue -Name 'AZURE_LOCATION' -Value 'eastus'
Initialize-AzdEnvironmentValue -Name 'AZURE_RESOURCE_GROUP' -Value "rg-$environmentName-gsa"
Initialize-AzdEnvironmentValue -Name 'GSA_ORGANIZATION_NAME' -Value $environmentName

if ([string]::IsNullOrWhiteSpace($env:AZURE_PRINCIPAL_ID)) {
    $principal = Get-AzurePrincipal
    Initialize-AzdEnvironmentValue -Name 'AZURE_PRINCIPAL_ID' -Value $principal.Id
    Initialize-AzdEnvironmentValue -Name 'AZURE_PRINCIPAL_TYPE' -Value $principal.Type
}

$tlsSource = Get-GsaTlsCertificateSource
$customerTls = $tlsSource -eq 'CustomerManaged'
if ($tlsSource -eq 'MicrosoftManaged') {
    Write-Information 'Microsoft-managed TLS inspection is configured in the Entra admin center. Confirm preview eligibility and pilot root trust before enabling inspection.' -InformationAction Continue
}

$profileChanges = @(
    foreach ($name in 'GSA_M365_PROFILE_STATE', 'GSA_PRIVATE_PROFILE_STATE', 'GSA_INTERNET_PROFILE_STATE') {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ($value -and $value.ToLowerInvariant() -notin 'enabled', 'disabled', 'unchanged') {
            throw "$name must be Enabled, Disabled, or Unchanged."
        }
        if ($value -and $value -ine 'Unchanged') { $name }
    }
)

$previewFeatures = @(
    Get-GsaBoolean $env:GSA_ENABLE_TENANT_ONBOARDING
    ($profileChanges.Count -gt 0)
    Get-GsaBoolean $env:GSA_ENABLE_QUICK_ACCESS
    Get-GsaBoolean $env:GSA_ENABLE_PRIVATE_ACCESS_APP
    $customerTls
    Get-GsaBoolean $env:GSA_ENABLE_INTERNET_BASELINE
)
if ($previewFeatures -contains $true) {
    Assert-GsaPreviewGate -Feature 'Configured Microsoft Graph operations' -Enabled $true
    $graphEnvironment = Get-GsaEnvironmentValue -Name 'GSA_GRAPH_ENVIRONMENT' -Required
    $capability = Get-GsaCloudCapability -AzureCloud $cloud.name -GraphEnvironment $graphEnvironment
    Assert-GsaCloudCapability -Capability $capability -Surface GraphCoreRead
    if ($profileChanges.Count -gt 0) {
        Assert-GsaCloudCapability -Capability $capability -Surface ForwardingMutation
    }
    if (Get-GsaBoolean $env:GSA_ENABLE_TENANT_ONBOARDING) {
        Assert-GsaCloudCapability -Capability $capability -Surface TenantOnboarding
    }
    if ((Get-GsaBoolean $env:GSA_ENABLE_QUICK_ACCESS) -or (Get-GsaBoolean $env:GSA_ENABLE_PRIVATE_ACCESS_APP)) {
        Assert-GsaCloudCapability -Capability $capability -Surface GraphMutation
    }
    if ($customerTls) {
        Assert-GsaCloudCapability -Capability $capability -Surface Tls
        Assert-GsaCloudCapability -Capability $capability -Surface AzureDataPlane
    }
    if (Get-GsaBoolean $env:GSA_ENABLE_INTERNET_BASELINE) {
        Assert-GsaCloudCapability -Capability $capability -Surface Filtering
    }
}

$privateEndpoint = Get-GsaBoolean $env:GSA_ENABLE_PRIVATE_ENDPOINT
if ($customerTls -and $privateEndpoint) {
    Get-GsaEnvironmentValue -Name 'GSA_PRIVATE_ENDPOINT_SUBNET_ID' -Required | Out-Null
    Get-GsaEnvironmentValue -Name 'GSA_PRIVATE_DNS_ZONE_ID' -Required | Out-Null
    if (-not (Get-GsaBoolean $env:GSA_ACKNOWLEDGE_PRIVATE_ENDPOINT_RUNNER_ACCESS)) {
        throw 'Private endpoint mode requires GSA_ACKNOWLEDGE_PRIVATE_ENDPOINT_RUNNER_ACCESS=true to confirm the postprovision runner has private DNS and Key Vault connectivity.'
    }
}

if ($customerTls -and (Get-GsaBoolean $env:GSA_ENABLE_DIAGNOSTICS)) {
    Get-GsaEnvironmentValue -Name 'GSA_LOG_ANALYTICS_WORKSPACE_ID' -Required | Out-Null
}

$assignmentMode = Get-GsaEnvironmentValue -Name 'GSA_INTUNE_ASSIGNMENT_MODE' -Default 'None'
if ($assignmentMode -notin 'None', 'PilotGroup', 'AllDevices') {
    throw 'GSA_INTUNE_ASSIGNMENT_MODE must be None, PilotGroup, or AllDevices.'
}
if ($assignmentMode -eq 'PilotGroup') {
    Get-GsaEnvironmentValue -Name 'GSA_PILOT_GROUP_ID' -Required | Out-Null
}
if (
    $assignmentMode -eq 'AllDevices' -or
    (Get-GsaBoolean $env:GSA_ALLOW_UNDOCUMENTED_TENANT_ONBOARDING)
) {
    if (-not (Get-GsaBoolean $env:GSA_ACKNOWLEDGE_LAB_MODE)) {
        throw 'Broad or tenant-wide preview operations require GSA_ACKNOWLEDGE_LAB_MODE=true.'
    }
}

$provisionCustomerTls = ([string]$customerTls).ToLowerInvariant()
if ($customerTls -or $env:GSA_DEPLOY_CUSTOMER_TLS_FOUNDATION) {
    if ($env:GSA_DEPLOY_CUSTOMER_TLS_FOUNDATION -cne $provisionCustomerTls) {
        & azd env set GSA_DEPLOY_CUSTOMER_TLS_FOUNDATION $provisionCustomerTls | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Failed to set the customer-managed TLS foundation deployment choice.' }
        $env:GSA_DEPLOY_CUSTOMER_TLS_FOUNDATION = $provisionCustomerTls
    }
}

Write-Information 'GSA pre-provision validation completed.' -InformationAction Continue
