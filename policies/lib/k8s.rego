# METADATA
# title: Kubernetes helpers
# description: Pod-spec accessors. A null container field means "not set in the
#   spec"; the helpers apply the documented API default and say when they did.
package cspm.k8s

import data.cspm.lib
import rego.v1

containers := object.get(lib.attrs, "containers", [])

# Containers that can set resource limits: application and init containers
# (ephemeral debug containers cannot declare resources).
limit_containers := [c | some c in containers; object.get(c, "ephemeral", false) == false]

# A pod declared for Windows nodes: Linux-only settings (privilege escalation,
# capabilities) do not apply to it, as in the Pod Security Standards.
windows if lib.value("os") == "windows"

pod := object.get(lib.attrs, "pod_security", {})

system_namespace if lib.ctx_bool("system_namespace")

field(c, k) := object.get(c, k, null)

# allowPrivilegeEscalation: unset means allowed; a privileged container always escalates.
escalation_allowed(c) if field(c, "allow_privilege_escalation") == true

escalation_allowed(c) if field(c, "allow_privilege_escalation") == null

escalation_allowed(c) if field(c, "privileged") == true

escalation_explicit(c) if field(c, "allow_privilege_escalation") == true

escalation_explicit(c) if field(c, "privileged") == true

# runAsNonRoot and runAsUser: the container setting overrides the pod setting.
effective(c, k) := field(c, k) if field(c, k) != null

effective(c, k) := object.get(pod, k, null) if field(c, k) == null

non_root_enforced(c) if effective(c, "run_as_non_root") == true

non_root_enforced(c) if {
	u := effective(c, "run_as_user")
	is_number(u)
	u > 0
}

dangerous_capabilities := {
	"ALL", "SYS_ADMIN", "NET_ADMIN", "NET_RAW", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO",
	"BPF", "PERFMON", "SYS_BOOT", "SETPCAP", "MAC_OVERRIDE", "MAC_ADMIN",
}

# An image is pinned by a digest, or by a tag other than "latest". The tag is the
# part after the last ":" of the last path segment (a registry port is not a tag);
# an image without a tag resolves to "latest".
pinned(image) if contains(image, "@sha256:")

pinned(image) if {
	not contains(image, "@")
	tag := image_tag(image)
	tag != ""
	tag != "latest"
}

image_tag(image) := t if {
	parts := split(image, "/")
	last := parts[count(parts) - 1]
	contains(last, ":")
	segs := split(last, ":")
	t := segs[count(segs) - 1]
}

image_tag(image) := "" if {
	parts := split(image, "/")
	not contains(parts[count(parts) - 1], ":")
}
