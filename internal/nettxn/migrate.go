package nettxn

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Detach removes only whole, reviewed Ethernet definitions. It is intentionally
// conservative: references, aliases and implicit matches need separate review.
// The caller must also check the merged view and active network writers.
func Detach(data []byte, selected map[string]string) ([]byte, error) {
	if len(selected) == 0 {
		return nil, errors.New("no interfaces selected")
	}
	var doc yaml.Node
	d := yaml.NewDecoder(bytes.NewReader(data))
	if e := d.Decode(&doc); e != nil {
		return nil, e
	}
	if d.Decode(new(yaml.Node)) != io.EOF {
		return nil, errors.New("expected one YAML document")
	}
	if e := simple(&doc); e != nil {
		return nil, e
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || len(root.Content) != 2 || root.Content[0].Value != "network" {
		return nil, errors.New("expected network mapping")
	}
	network := root.Content[1]
	if network.Kind != yaml.MappingNode {
		return nil, errors.New("invalid network")
	}
	var eth *yaml.Node
	var version bool
	for i := 0; i < len(network.Content); i += 2 {
		k, v := network.Content[i].Value, network.Content[i+1]
		switch k {
		case "version":
			version = v.Value == "2"
		case "renderer":
			if v.Value != "networkd" {
				return nil, errors.New("unsupported renderer")
			}
		case "ethernets":
			eth = v
		default:
			return nil, fmt.Errorf("cannot split network.%s", k)
		}
	}
	if !version || eth == nil || eth.Kind != yaml.MappingNode {
		return nil, errors.New("expected version 2 and ethernets")
	}
	keep := []*yaml.Node{}
	count := 0
	macs := map[string]bool{}
	for i := 0; i < len(eth.Content); i += 2 {
		key, v := eth.Content[i], eth.Content[i+1]
		name := key.Value
		if name == Managed || strings.ContainsAny(name, "*?[]") || v.Kind != yaml.MappingNode {
			return nil, errors.New("ambiguous Ethernet definition")
		}
		want, take := selected[name]
		var mac string
		for j := 0; j < len(v.Content); j += 2 {
			field, x := v.Content[j].Value, v.Content[j+1]
			switch field {
			case "match":
				if x.Kind != yaml.MappingNode || len(x.Content) != 2 || x.Content[0].Value != "macaddress" {
					return nil, fmt.Errorf("unsupported match for %s", name)
				}
				parsed, e := net.ParseMAC(x.Content[1].Value)
				if e != nil || len(parsed) != 6 || macs[parsed.String()] {
					return nil, errors.New("invalid or duplicate MAC")
				}
				mac = parsed.String()
				macs[mac] = true
			case "set-name":
				if x.Value != name {
					return nil, errors.New("rename requires manual review")
				}
			case "dhcp4", "dhcp6", "optional", "accept-ra", "link-local":
			default:
				if take {
					return nil, fmt.Errorf("unreviewed setting %s.%s", name, field)
				}
			}
		}
		if !take {
			keep = append(keep, key, v)
			continue
		}
		parsed, e := net.ParseMAC(want)
		if e != nil || len(parsed) != 6 || mac != "" && mac != parsed.String() {
			return nil, fmt.Errorf("identity mismatch for %s", name)
		}
		count++
	}
	if count != len(selected) {
		return nil, errors.New("selected definition missing")
	}
	if len(keep) == 0 && len(network.Content) == 4 {
		return nil, nil
	}
	eth.Content = keep
	return yaml.Marshal(&doc)
}

func simple(n *yaml.Node) error {
	if n.Anchor != "" || n.Kind == yaml.AliasNode || n.Tag == "!!merge" || n.Style&yaml.TaggedStyle != 0 {
		return errors.New("aliases, anchors and tags require review")
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Tag != "!!str" || seen[k.Value] {
				return errors.New("duplicate or non-string YAML key")
			}
			seen[k.Value] = true
		}
	}
	for _, c := range n.Content {
		if e := simple(c); e != nil {
			return e
		}
	}
	return nil
}
