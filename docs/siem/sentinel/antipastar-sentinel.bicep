// Antipastar → Microsoft Sentinel (Azure Monitor Logs Ingestion API)
//
// Creates in the resource group of an existing Log Analytics workspace:
//   - custom table AntipastarEvents_CL (schema 1.x, see docs/siem/README.md)
//   - data collection rule (kind Direct: has its own logs ingestion endpoint,
//     no separate data collection endpoint needed)
//   - role "Monitoring Metrics Publisher" on the DCR for Antipastar's app registration
//
// Prerequisite: an app registration (Entra ID) with a client secret. Pass the
// object ID of its service principal (Enterprise applications → Object ID),
// not the application (client) ID.
//
//   az deployment group create -g <resource group> \
//     --template-file antipastar-sentinel.bicep \
//     --parameters workspaceName=<workspace> principalId=<service principal object id>
//
// The outputs are the values to enter in Antipastar (Integrations → Sentinel).
// Column names and types must match backend/app/siem/schema.py: to_sentinel
// (checked by backend/tests/test_siem_sentinel.py).

@description('Name of the existing Log Analytics workspace (with Sentinel enabled)')
param workspaceName string

@description('Object ID of the service principal of Antipastar\'s app registration')
param principalId string

param location string = resourceGroup().location
param dcrName string = 'dcr-antipastar'

var streamName = 'Custom-AntipastarEvents'
var tableName = 'AntipastarEvents_CL'
// Monitoring Metrics Publisher (built-in role)
var publisherRoleId = '3913510d-42f4-4e42-8a64-420c390055eb'

var columns = [
  { name: 'TimeGenerated', type: 'datetime' }
  { name: 'EventId', type: 'string' }
  { name: 'SchemaVersion', type: 'string' }
  { name: 'Action', type: 'string' }
  { name: 'Severity', type: 'string' }
  { name: 'SeverityLevel', type: 'int' }
  { name: 'RuleId', type: 'string' }
  { name: 'Domain', type: 'string' }
  { name: 'DeviceHash', type: 'string' }
  { name: 'UrlHash', type: 'string' }
  { name: 'Findings', type: 'dynamic' }
  { name: 'ReceivedAt', type: 'datetime' }
  { name: 'AntipastarVersion', type: 'string' }
]

resource workspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspaceName
}

resource table 'Microsoft.OperationalInsights/workspaces/tables@2022-10-01' = {
  parent: workspace
  name: tableName
  properties: {
    schema: {
      name: tableName
      columns: columns
    }
  }
}

resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: dcrName
  location: location
  kind: 'Direct'
  properties: {
    streamDeclarations: {
      '${streamName}': {
        columns: columns
      }
    }
    destinations: {
      logAnalytics: [
        {
          name: 'workspace'
          workspaceResourceId: workspace.id
        }
      ]
    }
    dataFlows: [
      {
        streams: [ streamName ]
        destinations: [ 'workspace' ]
        transformKql: 'source'
        outputStream: 'Custom-${tableName}'
      }
    ]
  }
  dependsOn: [ table ]
}

resource publisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(dcr.id, principalId, publisherRoleId)
  scope: dcr
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', publisherRoleId)
    principalId: principalId
    principalType: 'ServicePrincipal'
  }
}

output tenantId string = subscription().tenantId
output logsIngestionEndpoint string = dcr.properties.endpoints.logsIngestion
output dcrImmutableId string = dcr.properties.immutableId
output streamName string = streamName
