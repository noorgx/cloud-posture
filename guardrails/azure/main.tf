terraform {
  required_version = ">= 1.9"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.50" }
  }
}

provider "azurerm" {
  features {}
}

variable "management_group_id" {
  type        = string
  description = "Management group the policies are assigned to, e.g. /providers/Microsoft.Management/managementGroups/landing-zones."
}

variable "location" {
  type    = string
  default = "westeurope"
}

# --- Preventive: deny public blob access and internet-exposed management ports --------------
resource "azurerm_policy_definition" "deny_public_blob" {
  name                = "posture-deny-public-blob"
  policy_type         = "Custom"
  mode                = "Indexed"
  display_name        = "Storage accounts must not allow public blob access"
  management_group_id = var.management_group_id
  policy_rule = jsonencode({
    if = { allOf = [
      { field = "type", equals = "Microsoft.Storage/storageAccounts" },
      { field = "Microsoft.Storage/storageAccounts/allowBlobPublicAccess", notEquals = false },
    ] }
    then = { effect = "deny" }
  })
}

resource "azurerm_policy_definition" "deny_mgmt_ports" {
  name                = "posture-deny-internet-mgmt-ports"
  policy_type         = "Custom"
  mode                = "All"
  display_name        = "NSG rules must not allow SSH or RDP from the internet"
  management_group_id = var.management_group_id
  policy_rule = jsonencode({
    if = { allOf = [
      { field = "type", equals = "Microsoft.Network/networkSecurityGroups/securityRules" },
      { field = "Microsoft.Network/networkSecurityGroups/securityRules/access", equals = "Allow" },
      { field = "Microsoft.Network/networkSecurityGroups/securityRules/direction", equals = "Inbound" },
      { anyOf = [
        { field = "Microsoft.Network/networkSecurityGroups/securityRules/sourceAddressPrefix", in = ["*", "Internet", "0.0.0.0/0"] },
      ] },
      { anyOf = [
        { field = "Microsoft.Network/networkSecurityGroups/securityRules/destinationPortRange", in = ["22", "3389", "*"] },
      ] },
    ] }
    then = { effect = "deny" }
  })
}

resource "azurerm_management_group_policy_assignment" "deny" {
  for_each = {
    public_blob = azurerm_policy_definition.deny_public_blob.id
    mgmt_ports  = azurerm_policy_definition.deny_mgmt_ports.id
  }
  name                 = "posture-${replace(each.key, "_", "-")}"
  management_group_id  = var.management_group_id
  policy_definition_id = each.value
}

# --- Corrective: a Logic App that receives Defender for Cloud alerts and opens the fix --------
resource "azurerm_resource_group" "posture" {
  name     = "rg-posture"
  location = var.location
}

resource "azurerm_logic_app_workflow" "remediate" {
  name                = "la-posture-remediate"
  location            = azurerm_resource_group.posture.location
  resource_group_name = azurerm_resource_group.posture.name
  identity { type = "SystemAssigned" }
}

resource "azurerm_logic_app_trigger_http_request" "defender" {
  name         = "defender-recommendation"
  logic_app_id = azurerm_logic_app_workflow.remediate.id
  schema = jsonencode({
    type = "object"
    properties = {
      controlKey = { type = "string" }
      resourceId = { type = "string" }
    }
  })
}

# Storage account found public: turn allowBlobPublicAccess off through ARM, authenticated with the
# Logic App's managed identity (needs Storage Account Contributor at the management group).
resource "azurerm_logic_app_action_custom" "close_public_blob" {
  name         = "close-public-blob"
  logic_app_id = azurerm_logic_app_workflow.remediate.id
  body = jsonencode({
    type       = "If"
    expression = { and = [{ equals = ["@triggerBody()?['controlKey']", "azure.storage.public_blob"] }] }
    actions = {
      patch_storage = {
        type = "Http"
        inputs = {
          method         = "PATCH"
          uri            = "https://management.azure.com@{triggerBody()?['resourceId']}?api-version=2023-05-01"
          body           = { properties = { allowBlobPublicAccess = false } }
          authentication = { type = "ManagedServiceIdentity" }
        }
      }
    }
    runAfter = {}
  })
}
