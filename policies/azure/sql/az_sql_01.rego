# METADATA
# title: AZ-SQL-01 Server SQL fara acces public
# description: Public network access to the Azure SQL server is disabled, unless the server is declared public.
# custom:
#   policy_id: AZ-SQL-01
#   version: 1
#   severity: high
#   level: C1
#   applicable_types: [azure.sql.server]
#   recommendation: Set public_network_access_enabled = false and connect through private endpoints.
package cspm.azure.sql.az_sql_01

import data.cspm.lib
import rego.v1

fields := ["public_network_access"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "DECLARED_PUBLIC"} if lib.ctx_bool("declared_public")

result := lib.unknown_result(fields) if {
	not lib.ctx_bool("declared_public")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "SQL_PUBLIC_NETWORK_ENABLED", "evidence": {"public_network_access": lib.value("public_network_access")}} if {
	not lib.ctx_bool("declared_public")
	lib.all_known(fields)
	lib.value("public_network_access") != "Disabled"
}

result := {"status": "PASS", "reason_code": "SQL_PUBLIC_NETWORK_DISABLED"} if {
	not lib.ctx_bool("declared_public")
	lib.all_known(fields)
	lib.value("public_network_access") == "Disabled"
}
