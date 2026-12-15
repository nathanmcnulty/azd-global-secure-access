#Requires -Version 7.6
param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$Caller,
    [Parameter(Mandatory)][ValidateSet('denied', 'wrongAccount', 'probeFailure', 'missingContext', 'missingScope')][string]$Scenario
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
$env:GSA_GRAPH_EXPECTED_ACCOUNT = 'operator@example.com'
$env:GSA_GRAPH_ALLOW_INTERACTIVE = if ($Scenario -eq 'denied') { 'false' } else { 'true' }

$global:gsaFixtureScenario = $Scenario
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
    if ($global:gsaFixtureScenario -eq 'missingContext') { return }
    [pscustomobject]@{
        TenantId            = $env:AZURE_TENANT_ID
        Environment         = 'Global'
        AuthType            = 'Delegated'
        TokenCredentialType = 'InteractiveBrowser'
        ContextScope        = 'CurrentUser'
        Account             = if ($global:gsaFixtureScenario -eq 'wrongAccount') { 'other@example.com' } else { 'operator@example.com' }
        Scopes              = if ($global:gsaFixtureScenario -eq 'missingScope') { ,@('Other.Scope') } else { @(
            'NetworkAccess.Read.All', 'NetworkAccess.ReadWrite.All', 'NetworkAccessPolicy.Read.All',
            'Policy.Read.All', 'LicenseAssignment.Read.All', 'User.Read', 'Directory.Read.All',
            'DeviceManagementConfiguration.Read.All'
        ) }
    }
}

function global:Connect-MgGraph {
    $global:connects++
    throw 'Unexpected interactive connection'
}

function global:Invoke-MgGraphRequest {
    [CmdletBinding()]
    param([string]$Method, [string]$Uri, [string]$OutputType)

    $global:requests.Add("$Method $Uri $OutputType")
    if ($global:gsaFixtureScenario -ne 'probeFailure' -or $global:requests.Count -ne 1 -or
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
    Requests     = $global:requests.ToArray()
} | ConvertTo-Json -Compress
