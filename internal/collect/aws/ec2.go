package aws

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"cloud-security-scanner/internal/domain"
)

func ec2Tags(ts []types.Tag) map[string]any {
	m := map[string]any{}
	for _, t := range ts {
		m[str(t.Key)] = str(t.Value)
	}
	return m
}

func (r *run) rec(region, typ, id, name, op string) domain.RawRecord {
	return domain.RawRecord{Region: region, Type: typ, NativeID: id, Name: name, Data: map[string]any{}, Collector: strings.SplitN(typ, ".", 3)[0] + "." + strings.SplitN(typ, ".", 3)[1], Operation: op}
}

func nameTag(ts []types.Tag, fallback string) string {
	for _, t := range ts {
		if str(t.Key) == "Name" && str(t.Value) != "" {
			return str(t.Value)
		}
	}
	return fallback
}

// ec2 collects instances, volumes, security groups and network objects of one region.
func (r *run) ec2(ctx context.Context, region string) {
	cl := r.c.Factory.EC2(region)
	const svc = "aws.ec2"
	k := func(typ, id string) string { return r.key(region, typ, id) }

	// Instances
	{
		p := ec2.NewDescribeInstancesPaginator(cl, &ec2.DescribeInstancesInput{}, func(o *ec2.DescribeInstancesPaginatorOptions) { o.StopOnDuplicateToken = true })
		r.list(ctx, svc, region, func(ctx context.Context) error {
			return r.pages(ctx, svc, region, p.HasMorePages, func(ctx context.Context) (int, error) {
				out, err := p.NextPage(ctx)
				if err != nil {
					return 0, err
				}
				n := 0
				for _, res := range out.Reservations {
					for _, in := range res.Instances {
						n++
						id := str(in.InstanceId)
						rec := r.rec(region, "aws.ec2.instance", id, nameTag(in.Tags, id), "ec2:DescribeInstances")
						d := rec.Data
						d["instance_id"] = id
						if in.State != nil {
							d["state"] = string(in.State.Name)
						}
						setPath(d, "network.public_ip", str(in.PublicIpAddress) != "")
						if in.MetadataOptions != nil {
							setPath(d, "metadata_options.http_tokens", string(in.MetadataOptions.HttpTokens))
							setPath(d, "metadata_options.http_endpoint", string(in.MetadataOptions.HttpEndpoint))
						}
						if s := str(in.SubnetId); s != "" {
							setPath(d, "links.subnet", k("aws.ec2.subnet", s))
						}
						if v := str(in.VpcId); v != "" {
							setPath(d, "links.vpc", k("aws.ec2.vpc", v))
						}
						sgs := []any{}
						for _, g := range in.SecurityGroups {
							sgs = append(sgs, k("aws.ec2.security_group", str(g.GroupId)))
						}
						setPath(d, "links.security_groups", sgs)
						if in.IamInstanceProfile != nil && str(in.IamInstanceProfile.Arn) != "" {
							setPath(d, "links.instance_profile", r.key("global", "aws.iam.instance_profile", lastSegment(str(in.IamInstanceProfile.Arn))))
						}
						d["tags"] = ec2Tags(in.Tags)
						r.emit(ctx, rec)
					}
				}
				return n, nil
			})
		})
	}
	// Volumes
	r.list(ctx, svc, region, func(ctx context.Context) error {
		p := ec2.NewDescribeVolumesPaginator(cl, &ec2.DescribeVolumesInput{}, func(o *ec2.DescribeVolumesPaginatorOptions) { o.StopOnDuplicateToken = true })
		return r.pages(ctx, svc, region, p.HasMorePages, func(ctx context.Context) (int, error) {
			out, err := p.NextPage(ctx)
			if err != nil {
				return 0, err
			}
			for _, v := range out.Volumes {
				id := str(v.VolumeId)
				rec := r.rec(region, "aws.ec2.volume", id, nameTag(v.Tags, id), "ec2:DescribeVolumes")
				rec.Data["volume_id"] = id
				if v.Encrypted != nil {
					rec.Data["encrypted"] = *v.Encrypted
				}
				insts := []any{}
				for _, a := range v.Attachments {
					insts = append(insts, k("aws.ec2.instance", str(a.InstanceId)))
				}
				setPath(rec.Data, "links.instances", insts)
				rec.Data["tags"] = ec2Tags(v.Tags)
				r.emit(ctx, rec)
			}
			return len(out.Volumes), nil
		})
	})
	// Security groups: one canonical rule per CIDR / source group, with its own description.
	r.list(ctx, svc, region, func(ctx context.Context) error {
		p := ec2.NewDescribeSecurityGroupsPaginator(cl, &ec2.DescribeSecurityGroupsInput{}, func(o *ec2.DescribeSecurityGroupsPaginatorOptions) { o.StopOnDuplicateToken = true })
		return r.pages(ctx, svc, region, p.HasMorePages, func(ctx context.Context) (int, error) {
			out, err := p.NextPage(ctx)
			if err != nil {
				return 0, err
			}
			for _, g := range out.SecurityGroups {
				id := str(g.GroupId)
				rec := r.rec(region, "aws.ec2.security_group", id, str(g.GroupName), "ec2:DescribeSecurityGroups")
				rec.Data["group_id"] = id
				rec.Data["group_name"] = str(g.GroupName)
				if v := str(g.VpcId); v != "" {
					setPath(rec.Data, "links.vpc", k("aws.ec2.vpc", v))
				}
				rec.Data["ingress"] = sgRules(g.IpPermissions)
				rec.Data["egress"] = sgRules(g.IpPermissionsEgress)
				rec.Data["tags"] = ec2Tags(g.Tags)
				r.emit(ctx, rec)
			}
			return len(out.SecurityGroups), nil
		})
	})
	// Subnets
	r.list(ctx, svc, region, func(ctx context.Context) error {
		p := ec2.NewDescribeSubnetsPaginator(cl, &ec2.DescribeSubnetsInput{}, func(o *ec2.DescribeSubnetsPaginatorOptions) { o.StopOnDuplicateToken = true })
		return r.pages(ctx, svc, region, p.HasMorePages, func(ctx context.Context) (int, error) {
			out, err := p.NextPage(ctx)
			if err != nil {
				return 0, err
			}
			for _, s := range out.Subnets {
				id := str(s.SubnetId)
				rec := r.rec(region, "aws.ec2.subnet", id, nameTag(s.Tags, id), "ec2:DescribeSubnets")
				rec.Data["subnet_id"] = id
				setPath(rec.Data, "links.vpc", k("aws.ec2.vpc", str(s.VpcId)))
				if s.MapPublicIpOnLaunch != nil {
					rec.Data["map_public_ip_on_launch"] = *s.MapPublicIpOnLaunch
				}
				rec.Data["tags"] = ec2Tags(s.Tags)
				r.emit(ctx, rec)
			}
			return len(out.Subnets), nil
		})
	})
	// VPCs
	r.list(ctx, svc, region, func(ctx context.Context) error {
		p := ec2.NewDescribeVpcsPaginator(cl, &ec2.DescribeVpcsInput{}, func(o *ec2.DescribeVpcsPaginatorOptions) { o.StopOnDuplicateToken = true })
		return r.pages(ctx, svc, region, p.HasMorePages, func(ctx context.Context) (int, error) {
			out, err := p.NextPage(ctx)
			if err != nil {
				return 0, err
			}
			for _, v := range out.Vpcs {
				id := str(v.VpcId)
				rec := r.rec(region, "aws.ec2.vpc", id, nameTag(v.Tags, id), "ec2:DescribeVpcs")
				rec.Data["vpc_id"] = id
				if v.IsDefault != nil {
					rec.Data["is_default"] = *v.IsDefault
				}
				rec.Data["tags"] = ec2Tags(v.Tags)
				r.emit(ctx, rec)
			}
			return len(out.Vpcs), nil
		})
	})
	// Route tables
	r.list(ctx, svc, region, func(ctx context.Context) error {
		p := ec2.NewDescribeRouteTablesPaginator(cl, &ec2.DescribeRouteTablesInput{}, func(o *ec2.DescribeRouteTablesPaginatorOptions) { o.StopOnDuplicateToken = true })
		return r.pages(ctx, svc, region, p.HasMorePages, func(ctx context.Context) (int, error) {
			out, err := p.NextPage(ctx)
			if err != nil {
				return 0, err
			}
			for _, t := range out.RouteTables {
				id := str(t.RouteTableId)
				rec := r.rec(region, "aws.ec2.route_table", id, nameTag(t.Tags, id), "ec2:DescribeRouteTables")
				rec.Data["route_table_id"] = id
				setPath(rec.Data, "links.vpc", k("aws.ec2.vpc", str(t.VpcId)))
				subnets := []any{}
				for _, a := range t.Associations {
					if s := str(a.SubnetId); s != "" {
						subnets = append(subnets, k("aws.ec2.subnet", s))
					}
				}
				setPath(rec.Data, "links.subnets", subnets)
				routes := []any{}
				for _, rt := range t.Routes {
					target := "other"
					switch {
					case strings.HasPrefix(str(rt.GatewayId), "igw-"):
						target = "internet_gateway"
					case str(rt.GatewayId) == "local":
						target = "local"
					case str(rt.NatGatewayId) != "":
						target = "nat_gateway"
					}
					dest := str(rt.DestinationCidrBlock)
					if dest == "" {
						dest = str(rt.DestinationIpv6CidrBlock)
					}
					routes = append(routes, map[string]any{"destination": dest, "target_type": target})
				}
				rec.Data["routes"] = routes
				rec.Data["tags"] = ec2Tags(t.Tags)
				r.emit(ctx, rec)
			}
			return len(out.RouteTables), nil
		})
	})
	// Internet gateways
	r.list(ctx, svc, region, func(ctx context.Context) error {
		p := ec2.NewDescribeInternetGatewaysPaginator(cl, &ec2.DescribeInternetGatewaysInput{}, func(o *ec2.DescribeInternetGatewaysPaginatorOptions) { o.StopOnDuplicateToken = true })
		return r.pages(ctx, svc, region, p.HasMorePages, func(ctx context.Context) (int, error) {
			out, err := p.NextPage(ctx)
			if err != nil {
				return 0, err
			}
			for _, g := range out.InternetGateways {
				id := str(g.InternetGatewayId)
				rec := r.rec(region, "aws.ec2.internet_gateway", id, nameTag(g.Tags, id), "ec2:DescribeInternetGateways")
				rec.Data["internet_gateway_id"] = id
				vpcs := []any{}
				for _, a := range g.Attachments {
					vpcs = append(vpcs, k("aws.ec2.vpc", str(a.VpcId)))
				}
				setPath(rec.Data, "links.vpcs", vpcs)
				rec.Data["tags"] = ec2Tags(g.Tags)
				r.emit(ctx, rec)
			}
			return len(out.InternetGateways), nil
		})
	})
	// Network ACLs
	r.list(ctx, svc, region, func(ctx context.Context) error {
		p := ec2.NewDescribeNetworkAclsPaginator(cl, &ec2.DescribeNetworkAclsInput{}, func(o *ec2.DescribeNetworkAclsPaginatorOptions) { o.StopOnDuplicateToken = true })
		return r.pages(ctx, svc, region, p.HasMorePages, func(ctx context.Context) (int, error) {
			out, err := p.NextPage(ctx)
			if err != nil {
				return 0, err
			}
			for _, a := range out.NetworkAcls {
				id := str(a.NetworkAclId)
				rec := r.rec(region, "aws.ec2.network_acl", id, nameTag(a.Tags, id), "ec2:DescribeNetworkAcls")
				rec.Data["network_acl_id"] = id
				setPath(rec.Data, "links.vpc", k("aws.ec2.vpc", str(a.VpcId)))
				entries := []any{}
				for _, e := range a.Entries {
					var num int32
					if e.RuleNumber != nil {
						num = *e.RuleNumber
					}
					egress := e.Egress != nil && *e.Egress
					entries = append(entries, map[string]any{"rule_number": int(num), "egress": egress, "cidr": str(e.CidrBlock), "action": string(e.RuleAction), "protocol": str(e.Protocol)})
				}
				rec.Data["entries"] = entries
				rec.Data["tags"] = ec2Tags(a.Tags)
				r.emit(ctx, rec)
			}
			return len(out.NetworkAcls), nil
		})
	})
	// Network interfaces
	r.list(ctx, svc, region, func(ctx context.Context) error {
		p := ec2.NewDescribeNetworkInterfacesPaginator(cl, &ec2.DescribeNetworkInterfacesInput{}, func(o *ec2.DescribeNetworkInterfacesPaginatorOptions) { o.StopOnDuplicateToken = true })
		return r.pages(ctx, svc, region, p.HasMorePages, func(ctx context.Context) (int, error) {
			out, err := p.NextPage(ctx)
			if err != nil {
				return 0, err
			}
			for _, n := range out.NetworkInterfaces {
				id := str(n.NetworkInterfaceId)
				rec := r.rec(region, "aws.ec2.network_interface", id, id, "ec2:DescribeNetworkInterfaces")
				rec.Data["network_interface_id"] = id
				setPath(rec.Data, "network.public_ip", n.Association != nil && str(n.Association.PublicIp) != "")
				setPath(rec.Data, "links.subnet", k("aws.ec2.subnet", str(n.SubnetId)))
				sgs := []any{}
				for _, g := range n.Groups {
					sgs = append(sgs, k("aws.ec2.security_group", str(g.GroupId)))
				}
				setPath(rec.Data, "links.security_groups", sgs)
				if n.Attachment != nil && str(n.Attachment.InstanceId) != "" {
					setPath(rec.Data, "links.instance", k("aws.ec2.instance", str(n.Attachment.InstanceId)))
				}
				r.emit(ctx, rec)
			}
			return len(out.NetworkInterfaces), nil
		})
	})
}

func sgRules(perms []types.IpPermission) []any {
	out := []any{}
	for _, p := range perms {
		base := func() map[string]any {
			m := map[string]any{"protocol": str(p.IpProtocol), "cidr_ipv4": []any{}, "cidr_ipv6": []any{}, "source_security_group_ids": []any{}}
			if p.FromPort != nil {
				m["from_port"] = int(*p.FromPort)
			}
			if p.ToPort != nil {
				m["to_port"] = int(*p.ToPort)
			}
			return m
		}
		for _, rg := range p.IpRanges {
			m := base()
			m["cidr_ipv4"] = []any{str(rg.CidrIp)}
			m["description"] = str(rg.Description)
			out = append(out, m)
		}
		for _, rg := range p.Ipv6Ranges {
			m := base()
			m["cidr_ipv6"] = []any{str(rg.CidrIpv6)}
			m["description"] = str(rg.Description)
			out = append(out, m)
		}
		for _, g := range p.UserIdGroupPairs {
			m := base()
			m["source_security_group_ids"] = []any{str(g.GroupId)}
			m["description"] = str(g.Description)
			out = append(out, m)
		}
		for _, pl := range p.PrefixListIds {
			m := base()
			m["prefix_list_id"] = str(pl.PrefixListId)
			m["description"] = str(pl.Description)
			out = append(out, m)
		}
	}
	return out
}

// list runs a listing and records failures in coverage without stopping other listings.
func (r *run) list(ctx context.Context, svc, region string, fn func(context.Context) error) {
	if err := fn(ctx); err != nil {
		r.cov.listFailed(svc, region, err)
	}
}

// pages drives a paginator under the service semaphore, counting pages and
// enforcing a maximum page count (in addition to StopOnDuplicateToken).
func (r *run) pages(ctx context.Context, svc, region string, more func() bool, next func(context.Context) (int, error)) error {
	n := 0
	for more() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n++
		if n > r.c.MaxPages {
			r.cov.note(svc, region, "pagination stopped at the page limit")
			return errTooManyPages
		}
		var items int
		err := r.call(ctx, svc, func(cctx context.Context) error {
			var e error
			items, e = next(cctx)
			return e
		})
		if err != nil {
			return err
		}
		r.cov.page(svc, region, items)
	}
	if n == 0 {
		r.cov.page(svc, region, 0)
	}
	return nil
}
