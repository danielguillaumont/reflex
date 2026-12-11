variable "region" {
  description = "Region for the lab bucket and secret."
  type        = string
  default     = "us-east-1"
}

variable "budget_email" {
  description = "Where the budget alarm goes."
  type        = string
}

variable "budget_usd" {
  description = "Monthly budget for the lab account, in USD."
  type        = string
  default     = "5"
}

variable "reflex_hub_account_id" {
  description = "Account Reflex runs from. Defaults to this account."
  type        = string
  default     = null
}
