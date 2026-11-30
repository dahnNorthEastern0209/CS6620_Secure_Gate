variable "project" {
  description = "Name prefix and Project tag for SecureGate resources"
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,40}$", var.project))
    error_message = "Project must contain 1 to 41 lowercase letters, numbers, or hyphens and start with a letter or number."
  }
}

variable "force_destroy" {
  description = "Allow deletion of the S3 bucket even when it contains scan reports"
  type        = bool
  default     = false
}
