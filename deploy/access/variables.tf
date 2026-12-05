variable "warpgate_url" {
  description = "HTTPS origin of the Warpgate control plane."
  type        = string

  validation {
    condition     = can(regex("^https://[^/?#@]+/?$", var.warpgate_url))
    error_message = "Use the HTTPS origin of Warpgate."
  }
}

variable "admin_api_token" {
  description = "Warpgate API token for the infrastructure service account."
  type        = string
  sensitive   = true
  ephemeral   = true
}

variable "users" {
  description = "Warpgate users, keyed by username. Manage authentication credentials separately."
  type = map(object({
    description                 = optional(string, "")
    credential_policy           = optional(map(list(string)))
    allowed_ip_ranges           = optional(list(string))
    rate_limit_bytes_per_second = optional(number)
  }))
  default = {}
}

variable "role_assignments" {
  description = "User access roles. Set an RFC3339 expiry for a temporary role. Omit expiry for a permanent role."
  type = map(object({
    username   = string
    role_id    = string
    expires_at = optional(string)
  }))
  default = {}
}

variable "agents" {
  description = "Agent accounts (non-human identities), keyed by name. Credentials are issued in Warpgate and never declared here."
  type = map(object({
    description       = optional(string, "")
    allowed_ip_ranges = optional(list(string))
  }))
  default = {}

  validation {
    condition     = alltrue([for name in keys(var.agents) : can(regex("^agent-[a-z0-9][a-z0-9-]{0,57}$", name))])
    error_message = "Agent names are agent- followed by lowercase letters, digits and hyphens."
  }
}

variable "agent_role_assignments" {
  description = "Access roles of agents. The roles' targets are all an agent may request; every request is still time-boxed."
  type = map(object({
    agent      = string
    role_id    = string
    expires_at = optional(string)
  }))
  default = {}
}

variable "agents_auto_approve" {
  description = "Emitted as agents.auto_approve in the runtime options: let agent requests for targets in the agent's roles that need no approval skip the human. Set false to have a human approve every agent request."
  type        = bool
  default     = true
}

variable "agent_credential_max_lifetime" {
  description = "Emitted as agents.credential_max_lifetime in the runtime options when set, such as \"30d\": every agent credential then needs an expiry within it. Null (the default): no cap, and credentials may be issued without an expiry."
  type        = string
  default     = null
}

variable "agent_report_retention" {
  description = "Emitted as agents.reports.retention in the runtime options: how long agent reports are kept."
  type        = string
  default     = "365d"
}

variable "agent_report_max_per_agent" {
  description = "Emitted as agents.reports.max_per_agent in the runtime options: at this many stored reports an agent's new reports are refused."
  type        = number
  default     = 10000

  validation {
    condition     = var.agent_report_max_per_agent >= 1 && floor(var.agent_report_max_per_agent) == var.agent_report_max_per_agent
    error_message = "agent_report_max_per_agent must be a positive whole number."
  }
}

variable "mfa_enforcement" {
  description = "Warpgate MFA policy. Enroll prompts web users to set up TOTP. Require enforces MFA across interactive authentication."
  type        = string
  default     = "Require"

  validation {
    condition     = contains(["Enroll", "Require"], var.mfa_enforcement)
    error_message = "Use Enroll or Require."
  }
}

variable "mfa_policy_exempt_sso_users" {
  description = "Rely on the SSO provider's MFA policy for SSO users."
  type        = bool
  default     = false
}

variable "ticket_lifetime_seconds" {
  description = "Maximum time to redeem the one-use SSH ticket."
  type        = number
  default     = 300

  validation {
    condition     = var.ticket_lifetime_seconds >= 60 && var.ticket_lifetime_seconds <= 3600 && floor(var.ticket_lifetime_seconds) == var.ticket_lifetime_seconds
    error_message = "Set a whole number between 60 and 3600 seconds."
  }
}

variable "show_targets_for_escalation" {
  description = "Allow users to request a ticket to targets they could not otherwise access."
  type        = bool
  default     = true
}

variable "session_open_timeout" {
  description = "Warpgate duration for SSH opening, including approvals and target authentication."
  type        = string
  default     = "3m"
}

variable "session_max_age" {
  description = "Warpgate duration for the active SSH session."
  type        = string
  default     = "30m"
}

variable "recordings_s3" {
  description = "Optional output from the adjacent audit deployment. Storage credentials come from the Warpgate workload."
  type = object({
    bucket                 = string
    endpoint               = optional(string)
    region                 = string
    path_style             = bool
    prefix                 = string
    serve_through_warpgate = bool
  })
  default = null
}
