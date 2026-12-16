// Example parameters for jit/infra/main.bicep. Copy, fill in, and pass with -p.
using 'main.bicep'

param prefix = 'ciampilot'
param externalTenantId = '<external tenant id>'
param externalTenantSubdomain = '<subdomain>'
param extensionAppId = '' // from setup-jit.cmd; redeploy or set the app setting afterwards
param legacyMode = 'mock-hashes'
param vaultOperatorPrincipalId = '' // az ad signed-in-user show --query id -o tsv
