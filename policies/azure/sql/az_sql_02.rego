# METADATA
# title: AZ-SQL-02 TLS minim 1.2 pe serverul SQL
# description: The Azure SQL server requires TLS 1.2 or later from clients.
# custom:
#   policy_id: AZ-SQL-02
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [azure.sql.server]
#   recommendation: Set minimum_tls_version = 1.2.
package cspm.azure.sql.az_sql_02

import data.cspm.lib
import rego.v1

fields := ["minimal_tls_version"]

modern := {"1.2", "1.3"}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "TLS_BELOW_1_2", "evidence": {"minimal_tls_version": lib.value("minimal_tls_version")}} if {
	lib.all_known(fields)
	not lib.value("minimal_tls_version") in modern
}

result := {"status": "PASS", "reason_code": "TLS_1_2_OR_LATER"} if {
	lib.all_known(fields)
	lib.value("minimal_tls_version") in modern
}
