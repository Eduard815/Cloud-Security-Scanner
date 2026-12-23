# METADATA
# title: AZ-VM-02 Autentificare cu parola dezactivata pe Linux
# description: A Linux virtual machine disables password authentication (SSH keys only). Windows machines are not applicable.
# custom:
#   policy_id: AZ-VM-02
#   version: 1
#   severity: medium
#   level: E2
#   applicable_types: [azure.compute.vm]
#   recommendation: Set disable_password_authentication = true and use SSH keys.
package cspm.azure.compute.az_vm_02

import data.cspm.lib
import rego.v1

fields := ["os_type", "password_authentication_disabled"]

windows if {
	lib.known("os_type")
	lib.value("os_type") == "Windows"
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "WINDOWS_VM"} if windows

result := lib.unknown_result(fields) if {
	not windows
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "PASSWORD_AUTH_ENABLED", "evidence": {"password_authentication_disabled": false}} if {
	not windows
	lib.all_known(fields)
	lib.value("password_authentication_disabled") == false
}

result := {"status": "PASS", "reason_code": "PASSWORD_AUTH_DISABLED"} if {
	not windows
	lib.all_known(fields)
	lib.value("password_authentication_disabled") == true
}
