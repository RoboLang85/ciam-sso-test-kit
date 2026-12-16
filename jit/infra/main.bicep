// Azure resources for the just-in-time password migration Function (runbook W13 step 4).
// Flex Consumption Function App (Linux, Node.js 22) with a system-assigned managed identity; identity-only
// storage (no shared keys); Key Vault (RBAC) holding the decryption key and mock-user hashes, referenced from
// app settings; Application Insights for the redacted outcome logs. Secrets are NOT in this template:
// upload them with az keyvault secret set after deployment (jit/README.md).
//
// Deploy: az deployment group create -g <rg> -f jit/infra/main.bicep -p jit/infra/main.bicepparam
targetScope = 'resourceGroup'

@description('Short prefix for resource names (lowercase letters and digits).')
@minLength(3)
@maxLength(12)
param prefix string

param location string = resourceGroup().location

@description('Entra External ID tenant ID that calls the function (not necessarily the Azure subscription tenant).')
param externalTenantId string

@description('External tenant subdomain: the part before .ciamlogin.com.')
param externalTenantSubdomain string

@description('appId of the JIT extension app registration, printed by setup-jit.cmd. Leave empty on the first deployment.')
param extensionAppId string = ''

@allowed(['mock-hashes', 'okta-authn'])
param legacyMode string = 'mock-hashes'

@description('Okta classic authentication endpoint, https://<org>/api/v1/authn (okta-authn mode only).')
param legacyAuthnUrl string = ''

@description('Object ID of the person or pipeline that uploads the Key Vault secrets (Key Vault Secrets Officer). Empty to skip.')
param vaultOperatorPrincipalId string = ''

@description('Purge protection keeps deleted secrets for 90 days and blocks reuse of the vault name. Recommended for anything beyond a throwaway demo.')
param enablePurgeProtection bool = true

param tags object = { workload: 'ciam-jit-migration', dataClassification: 'synthetic-test' }

var suffix = uniqueString(resourceGroup().id, prefix)
var functionAppName = '${prefix}-jit-${suffix}'
var storageName = take('${prefix}jit${suffix}', 24)
var vaultName = take('${prefix}-jit-${suffix}', 24)
var deploymentContainer = 'app-package'

// Built-in role definition IDs
var roles = {
  storageBlobDataOwner: 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'
  storageQueueDataContributor: '974c5e8b-45b9-4653-ba55-5f855dd0fb88'
  storageTableDataContributor: '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'
  keyVaultSecretsUser: '4633458b-17de-408a-b874-0445c86b69e6'
  keyVaultSecretsOfficer: 'b86a8fe4-44ce-4948-aee5-eccb2c155cd7'
}

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${prefix}-jit-logs-${suffix}'
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 90
  }
}

resource insights 'Microsoft.Insights/components@2020-02-02' = {
  name: '${prefix}-jit-ai-${suffix}'
  location: location
  kind: 'web'
  tags: tags
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logs.id
    DisableLocalAuth: false
  }
}

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageName
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  tags: tags
  properties: {
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false // identity-only access
    defaultToOAuthAuthentication: true
  }
  resource blobs 'blobServices' = {
    name: 'default'
    resource container 'containers' = {
      name: deploymentContainer
    }
  }
}

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: vaultName
  location: location
  tags: tags
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: enablePurgeProtection ? true : null
    publicNetworkAccess: 'Enabled' // secrets are uploaded from the operator's laptop
  }
}

resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: '${prefix}-jit-plan-${suffix}'
  location: location
  kind: 'functionapp'
  tags: tags
  sku: { tier: 'FlexConsumption', name: 'FC1' }
  properties: { reserved: true }
}

var kvRef = 'VaultName=${vault.name}'
resource site 'Microsoft.Web/sites@2024-04-01' = {
  name: functionAppName
  location: location
  kind: 'functionapp,linux'
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    keyVaultReferenceIdentity: 'SystemAssigned'
    siteConfig: {
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      http20Enabled: true
      appSettings: [
        { name: 'AzureWebJobsStorage__accountName', value: storage.name }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: insights.properties.ConnectionString }
        { name: 'TENANT_ID', value: externalTenantId }
        { name: 'TENANT_SUBDOMAIN', value: externalTenantSubdomain }
        { name: 'EXTENSION_APP_ID', value: extensionAppId }
        { name: 'DECRYPT_KEY_PEM', value: '@Microsoft.KeyVault(${kvRef};SecretName=jit-decrypt-key)' }
        { name: 'LEGACY_MODE', value: legacyMode }
        { name: 'MOCK_LEGACY_USERS', value: legacyMode == 'mock-hashes' ? '@Microsoft.KeyVault(${kvRef};SecretName=jit-mock-legacy-users)' : '' }
        { name: 'LEGACY_AUTHN_URL', value: legacyAuthnUrl }
        { name: 'LEGACY_TIMEOUT_MS', value: '1500' }
        { name: 'STRICT_USERNAME_MATCH', value: 'true' }
        { name: 'MIN_PASSWORD_POLICY', value: 'on' }
      ]
    }
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}${deploymentContainer}'
          authentication: { type: 'SystemAssignedIdentity' }
        }
      }
      scaleAndConcurrency: {
        maximumInstanceCount: 40
        instanceMemoryMB: 2048
      }
      runtime: { name: 'node', version: '22' }
    }
  }
}

// Disable basic-auth publishing (FTP and SCM): deployments use Entra credentials.
resource ftpPolicy 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-04-01' = {
  parent: site
  name: 'ftp'
  properties: { allow: false }
}
resource scmPolicy 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-04-01' = {
  parent: site
  name: 'scm'
  properties: { allow: false }
}

// Least-privilege role assignments for the function's managed identity.
resource siteStorageRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for r in [roles.storageBlobDataOwner, roles.storageQueueDataContributor, roles.storageTableDataContributor]: {
  name: guid(storage.id, site.id, r)
  scope: storage
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', r)
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
  }
}]

resource siteVaultRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, site.id, roles.keyVaultSecretsUser)
  scope: vault
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.keyVaultSecretsUser)
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource officerRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(vaultOperatorPrincipalId)) {
  name: guid(vault.id, vaultOperatorPrincipalId, roles.keyVaultSecretsOfficer)
  scope: vault
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.keyVaultSecretsOfficer)
    principalId: vaultOperatorPrincipalId
  }
}

output functionAppName string = site.name
output functionHost string = site.properties.defaultHostName
output keyVaultName string = vault.name
output applicationInsightsName string = insights.name
