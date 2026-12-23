package normalize

// Kind is the expected JSON shape of an allow-listed attribute.
type Kind int

const (
	KindBool Kind = iota + 1
	KindString
	KindInt
	KindStringList
	KindStringMap
	KindObject     // free-form object, e.g. a parsed IAM policy document
	KindObjectList // list of objects, e.g. security group rules
)

// Field is one allow-listed attribute, addressed by dotted path.
type Field struct {
	Path string
	Kind Kind
	Enum []string // optional allowed values for strings
}

// TypeSchema is the strict allowlist for one canonical resource type.
type TypeSchema struct {
	Type   string
	Global bool // IAM and account-level objects have region "global"
	Fields []Field
}

func f(path string, k Kind, enum ...string) Field { return Field{Path: path, Kind: k, Enum: enum} }

var tags = f("tags", KindStringMap)

// Schemas is the registry of canonical types. Anything not listed here is
// dropped by the normalizer and reported as UNSUPPORTED coverage.
var Schemas = map[string]TypeSchema{
	"aws.s3.bucket": {Type: "aws.s3.bucket", Global: false, Fields: []Field{
		f("name", KindString), f("arn", KindString),
		f("public_access_block.block_public_acls", KindBool),
		f("public_access_block.ignore_public_acls", KindBool),
		f("public_access_block.block_public_policy", KindBool),
		f("public_access_block.restrict_public_buckets", KindBool),
		f("policy_status.is_public", KindBool),
		f("policy", KindObject),
		f("versioning.status", KindString, "Enabled", "Suspended", "Disabled"),
		f("encryption.sse_algorithm", KindString),
		f("encryption.source", KindString, "explicit", "aws_default"),
		f("ownership.object_ownership", KindString, "BucketOwnerEnforced", "BucketOwnerPreferred", "ObjectWriter", "NOT_CONFIGURED"),
		tags,
	}},
	"aws.s3.account_public_access_block": {Type: "aws.s3.account_public_access_block", Global: true, Fields: []Field{
		f("block_public_acls", KindBool), f("ignore_public_acls", KindBool),
		f("block_public_policy", KindBool), f("restrict_public_buckets", KindBool),
	}},
	"aws.ec2.instance": {Type: "aws.ec2.instance", Fields: []Field{
		f("instance_id", KindString), f("state", KindString),
		f("network.public_ip", KindBool),
		f("metadata_options.http_tokens", KindString, "required", "optional"),
		f("metadata_options.http_endpoint", KindString, "enabled", "disabled"),
		f("links.subnet", KindString), f("links.vpc", KindString),
		f("links.security_groups", KindStringList), f("links.instance_profile", KindString),
		tags,
	}},
	"aws.ec2.volume": {Type: "aws.ec2.volume", Fields: []Field{
		f("volume_id", KindString), f("encrypted", KindBool), f("links.instances", KindStringList), tags,
	}},
	"aws.ec2.security_group": {Type: "aws.ec2.security_group", Fields: []Field{
		f("group_id", KindString), f("group_name", KindString), f("links.vpc", KindString),
		f("ingress", KindObjectList), f("egress", KindObjectList), f("known_ingress_cidrs", KindStringList), tags,
	}},
	"aws.ec2.subnet": {Type: "aws.ec2.subnet", Fields: []Field{
		f("subnet_id", KindString), f("links.vpc", KindString), f("map_public_ip_on_launch", KindBool), tags,
	}},
	"aws.ec2.vpc": {Type: "aws.ec2.vpc", Fields: []Field{f("vpc_id", KindString), f("is_default", KindBool), tags}},
	"aws.ec2.route_table": {Type: "aws.ec2.route_table", Fields: []Field{
		f("route_table_id", KindString), f("links.vpc", KindString), f("links.subnets", KindStringList), f("routes", KindObjectList), tags,
	}},
	"aws.ec2.internet_gateway": {Type: "aws.ec2.internet_gateway", Fields: []Field{
		f("internet_gateway_id", KindString), f("links.vpcs", KindStringList), tags,
	}},
	"aws.ec2.network_acl": {Type: "aws.ec2.network_acl", Fields: []Field{
		f("network_acl_id", KindString), f("links.vpc", KindString), f("entries", KindObjectList), tags,
	}},
	"aws.ec2.network_interface": {Type: "aws.ec2.network_interface", Fields: []Field{
		f("network_interface_id", KindString), f("network.public_ip", KindBool), f("links.subnet", KindString),
		f("links.security_groups", KindStringList), f("links.instance", KindString),
	}},
	"aws.iam.role": {Type: "aws.iam.role", Global: true, Fields: []Field{
		f("role_name", KindString), f("arn", KindString), f("path", KindString),
		f("trust_policy", KindObject), f("permissions_boundary_arn", KindString),
		f("attached_policy_arns", KindStringList), f("links.attached_policies", KindStringList),
		f("inline_policies", KindObjectList), tags,
	}},
	"aws.iam.policy": {Type: "aws.iam.policy", Global: true, Fields: []Field{
		f("policy_name", KindString), f("arn", KindString), f("aws_managed", KindBool),
		f("default_version_id", KindString), f("document", KindObject),
	}},
	"aws.iam.instance_profile": {Type: "aws.iam.instance_profile", Global: true, Fields: []Field{
		f("name", KindString), f("arn", KindString), f("links.roles", KindStringList),
	}},
	"aws.rds.instance": {Type: "aws.rds.instance", Fields: []Field{
		f("identifier", KindString), f("arn", KindString), f("engine", KindString),
		f("publicly_accessible", KindBool), f("storage_encrypted", KindBool),
		f("backup_retention_period", KindInt), f("deletion_protection", KindBool),
		f("links.security_groups", KindStringList), tags,
	}},
	"aws.cloudtrail.trail": {Type: "aws.cloudtrail.trail", Fields: []Field{
		f("name", KindString), f("arn", KindString), f("is_logging", KindBool),
		f("is_multi_region_trail", KindBool), f("log_file_validation_enabled", KindBool), f("home_region", KindString), tags,
	}},
	// Coverage extension (ADR-0011): more services, account settings and IAM users.
	"aws.kms.key": {Type: "aws.kms.key", Fields: []Field{
		f("key_id", KindString), f("arn", KindString), f("key_manager", KindString, "CUSTOMER", "AWS"),
		f("key_spec", KindString), f("key_state", KindString), f("rotation_enabled", KindBool), f("policy_public", KindBool), tags,
	}},
	"aws.lambda.function": {Type: "aws.lambda.function", Fields: []Field{
		f("function_name", KindString), f("arn", KindString), f("runtime", KindString), f("policy_public", KindBool),
		f("url_auth_type", KindString, "NONE", "AWS_IAM", "NO_URL"), tags,
	}},
	"aws.dynamodb.table": {Type: "aws.dynamodb.table", Fields: []Field{
		f("table_name", KindString), f("arn", KindString), f("point_in_time_recovery", KindBool), tags,
	}},
	"aws.sqs.queue": {Type: "aws.sqs.queue", Fields: []Field{
		f("queue_name", KindString), f("arn", KindString), f("policy_public", KindBool),
		f("sse_sqs_enabled", KindBool), f("kms_master_key_id", KindString), tags,
	}},
	"aws.sns.topic": {Type: "aws.sns.topic", Fields: []Field{
		f("name", KindString), f("arn", KindString), f("policy_public", KindBool), f("kms_master_key_id", KindString), tags,
	}},
	"aws.elbv2.load_balancer": {Type: "aws.elbv2.load_balancer", Fields: []Field{
		f("name", KindString), f("arn", KindString), f("type", KindString, "application", "network", "gateway"),
		f("scheme", KindString, "internet-facing", "internal"), f("drop_invalid_header_fields", KindBool),
		f("access_logs_enabled", KindBool), f("listeners", KindObjectList), tags,
	}},
	"aws.ecr.repository": {Type: "aws.ecr.repository", Fields: []Field{
		f("name", KindString), f("arn", KindString), f("scan_on_push", KindBool),
		f("image_tag_mutability", KindString, "MUTABLE", "IMMUTABLE", "MUTABLE_WITH_EXCLUSION", "IMMUTABLE_WITH_EXCLUSION"),
		f("policy_public", KindBool), tags,
	}},
	"aws.eks.cluster": {Type: "aws.eks.cluster", Fields: []Field{
		f("name", KindString), f("arn", KindString), f("endpoint_public_access", KindBool), f("public_access_cidrs", KindStringList),
		f("secrets_encryption", KindBool), f("enabled_log_types", KindStringList), tags,
	}},
	"aws.iam.password_policy": {Type: "aws.iam.password_policy", Global: true, Fields: []Field{
		f("exists", KindBool), f("minimum_password_length", KindInt), f("password_reuse_prevention", KindInt),
	}},
	"aws.iam.account_summary": {Type: "aws.iam.account_summary", Global: true, Fields: []Field{
		f("root_mfa_enabled", KindBool), f("root_access_keys_present", KindBool),
	}},
	"aws.iam.user": {Type: "aws.iam.user", Global: true, Fields: []Field{
		f("user_name", KindString), f("arn", KindString), f("console_access", KindBool), f("mfa_device_count", KindInt),
		f("access_keys", KindObjectList), tags,
	}},
	"aws.ec2.account_settings":    {Type: "aws.ec2.account_settings", Fields: []Field{f("ebs_encryption_by_default", KindBool)}},
	"aws.guardduty.region_status": {Type: "aws.guardduty.region_status", Fields: []Field{f("enabled", KindBool), f("detector_count", KindInt)}},
	"aws.config.region_status":    {Type: "aws.config.region_status", Fields: []Field{f("recording", KindBool), f("all_supported", KindBool)}},
	"aws.cloudfront.distribution": {Type: "aws.cloudfront.distribution", Global: true, Fields: []Field{
		f("id", KindString), f("arn", KindString), f("viewer_protocol_policies", KindStringList), tags,
	}},

	// ---- Kubernetes (E1). Region is the namespace; cluster-scoped objects use "global".
	// Container objects keep null for fields the spec leaves unset: the rules apply the
	// documented API default and say so in the evidence ("defaulted").
	"k8s.workload": {Type: "k8s.workload", Fields: []Field{
		f("kind", KindString, "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"),
		f("namespace", KindString), f("service_account", KindString),
		f("host_network", KindBool), f("host_pid", KindBool), f("host_ipc", KindBool),
		f("pod_security", KindObject), f("containers", KindObjectList), f("pod_labels", KindStringMap),
		f("os", KindString), f("links.service_account", KindString), f("host_path_volumes", KindStringList), tags,
	}},
	"k8s.ingress": {Type: "k8s.ingress", Fields: []Field{
		f("namespace", KindString), f("hosts", KindStringList), f("tls_sections", KindInt), f("tls_hosts", KindStringList), tags,
	}},
	"k8s.service": {Type: "k8s.service", Fields: []Field{
		f("namespace", KindString), f("service_type", KindString, "ClusterIP", "NodePort", "LoadBalancer", "ExternalName"),
		f("selector", KindStringMap), f("ports", KindObjectList),
		f("load_balancer_source_ranges", KindStringList), f("external_ips", KindStringList), tags,
	}},
	"k8s.service_account": {Type: "k8s.service_account", Fields: []Field{
		f("namespace", KindString), f("automount_token", KindBool), tags,
	}},
	"k8s.role": {Type: "k8s.role", Fields: []Field{
		f("kind", KindString, "Role", "ClusterRole"), f("namespace", KindString),
		f("rules", KindObjectList), f("aggregated", KindBool), f("builtin", KindBool), tags,
	}},
	"k8s.role_binding": {Type: "k8s.role_binding", Fields: []Field{
		f("kind", KindString, "RoleBinding", "ClusterRoleBinding"), f("namespace", KindString),
		f("role_ref", KindObject), f("subjects", KindObjectList), f("builtin", KindBool),
		f("links.role", KindString), f("links.service_accounts", KindStringList), tags,
	}},
	"k8s.network_policy": {Type: "k8s.network_policy", Fields: []Field{
		f("namespace", KindString), f("selects_all_pods", KindBool), f("policy_types", KindStringList),
		f("ingress_rules", KindInt), f("egress_rules", KindInt), tags,
	}},
	"k8s.namespace": {Type: "k8s.namespace", Fields: []Field{
		f("name", KindString), f("network_policies", KindObjectList), f("pod_security_enforce", KindString), tags,
	}},

	// ---- Azure (E2). Region is the ARM location; ids are lower-cased ARM resource ids.
	"azure.storage.account": {Type: "azure.storage.account", Fields: []Field{
		f("name", KindString), f("resource_group", KindString),
		f("allow_blob_public_access", KindBool), f("https_only", KindBool),
		f("minimum_tls_version", KindString, "TLS1_0", "TLS1_1", "TLS1_2", "TLS1_3"),
		f("public_network_access", KindString, "Enabled", "Disabled", "SecuredByPerimeter"),
		f("network_default_action", KindString, "Allow", "Deny"),
		f("allow_shared_key_access", KindBool), tags,
	}},
	"azure.network.nsg": {Type: "azure.network.nsg", Fields: []Field{
		f("name", KindString), f("resource_group", KindString), f("security_rules", KindObjectList),
		f("links.subnets", KindStringList), f("links.network_interfaces", KindStringList), tags,
	}},
	"azure.network.nic": {Type: "azure.network.nic", Fields: []Field{
		f("name", KindString), f("resource_group", KindString), f("public_ip", KindBool),
		f("links.vm", KindString), f("links.nsg", KindString), tags,
	}},
	"azure.keyvault.vault": {Type: "azure.keyvault.vault", Fields: []Field{
		f("name", KindString), f("resource_group", KindString), f("purge_protection", KindBool),
		f("public_network_access", KindString), f("network_default_action", KindString), tags,
	}},
	"azure.sql.server": {Type: "azure.sql.server", Fields: []Field{
		f("name", KindString), f("resource_group", KindString), f("public_network_access", KindString), f("minimal_tls_version", KindString), tags,
	}},
	"azure.web.site": {Type: "azure.web.site", Fields: []Field{
		f("name", KindString), f("resource_group", KindString), f("https_only", KindBool), tags,
	}},
	"azure.compute.vm": {Type: "azure.compute.vm", Fields: []Field{
		f("name", KindString), f("resource_group", KindString), f("os_type", KindString, "Linux", "Windows"),
		f("password_authentication_disabled", KindBool), f("encryption_at_host", KindBool),
		f("network.public_ip", KindBool), f("links.network_interfaces", KindStringList),
		f("links.security_groups", KindStringList), tags,
	}},
}

// Supported reports whether a canonical type has a schema.
func Supported(typ string) bool { _, ok := Schemas[typ]; return ok }
