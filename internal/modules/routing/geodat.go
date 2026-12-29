package routing

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// GeoCIDR 表示单个规范化后的 IPv4/IPv6 网段，对应 V2Ray geoip.proto 的 CIDR message。
type GeoCIDR struct {
	IP     []byte // IPv4 为 4 字节，IPv6 为 16 字节（网络地址，主机位已清零）
	Prefix uint32
}

// GeoIPGroup 表示单个标签及其网段列表，对应 V2Ray geoip.proto 的 GeoIP message。
type GeoIPGroup struct {
	CountryCode string // 按 V2Ray 约定统一大写，如 CLOUDFLARE / FASTLY / AKAMAI / CUSTOM
	CIDRs       []GeoCIDR
}

// NormalizeCIDRs 校验、规范化（屏蔽主机位）、去重并排序一组 CIDR 字符串。
func NormalizeCIDRs(rawList []string) ([]string, error) {
	seen := make(map[netip.Prefix]struct{}, len(rawList))
	prefixes := make([]netip.Prefix, 0, len(rawList))
	for _, raw := range rawList {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			// 允许用户输入裸 IP（自动补 /32 或 /128），提升小白容错体验。
			addr, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("无效的网段或 IP：%q", raw)
			}
			addr = addr.Unmap()
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		p = p.Masked()
		if p.Bits() == 0 {
			return nil, fmt.Errorf("出于安全限制，禁止使用全网段默认路由 CIDR %q", raw)
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		prefixes = append(prefixes, p)
	}
	sort.Slice(prefixes, func(i, j int) bool {
		a, b := prefixes[i], prefixes[j]
		if a.Addr().Is4() != b.Addr().Is4() {
			return a.Addr().Is4()
		}
		if cmp := a.Addr().Compare(b.Addr()); cmp != 0 {
			return cmp < 0
		}
		return a.Bits() < b.Bits()
	})
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		out[i] = p.String()
	}
	return out, nil
}

// EncodeGeoIPList 使用纯 Go 零依赖编码标准 V2Ray GeoIPList protobuf 二进制：
//
//	message GeoIPList { repeated GeoIP entry = 1; }
//	message GeoIP     { string country_code = 1; repeated CIDR cidr = 2; bool reverse_match = 3; }
//	message CIDR      { bytes ip = 1; uint32 prefix = 2; }
//
// 为彻底避免双栈 IPv6 黑洞且不泄漏 CDN 流量，每组会自动按地址族拆分为独立标签：
//   - IPv4：保持原名（如 cloudflare / fastly / akamai / custom）
//   - IPv6：追加 _v6 后缀（如 cloudflare_v6 / fastly_v6 / akamai_v6 / custom_v6）
//
// 仅编码非空分组，并返回实际写入 cdn.dat 的小写标签列表。
func EncodeGeoIPList(groups map[string][]string) ([]byte, []string, error) {
	// 收集并按 IPv4 / IPv6 拆分规范化 CIDR。
	split := make(map[string][]string, len(groups)*2)
	for rawKey, rawCIDRs := range groups {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		if key == "" || len(rawCIDRs) == 0 {
			continue
		}
		norm, err := NormalizeCIDRs(rawCIDRs)
		if err != nil {
			return nil, nil, fmt.Errorf("分组 %s 存在非法网段：%w", key, err)
		}
		if len(norm) == 0 {
			continue
		}
		if strings.HasSuffix(key, "_v6") {
			split[key] = append(split[key], norm...)
			continue
		}
		var v4List, v6List []string
		for _, cidrStr := range norm {
			p := netip.MustParsePrefix(cidrStr).Masked()
			addr := p.Addr()
			if addr.Is4In6() {
				addr = addr.Unmap()
			}
			if addr.Is4() {
				v4List = append(v4List, netip.PrefixFrom(addr, p.Bits()).String())
			} else {
				v6List = append(v6List, p.String())
			}
		}
		if len(v4List) > 0 {
			split[key] = append(split[key], v4List...)
		}
		if len(v6List) > 0 {
			v6Key := key + "_v6"
			split[v6Key] = append(split[v6Key], v6List...)
		}
	}

	// 固定顺序优先输出 IPv4 四组，再输出 IPv6 四组，其余按字母序稳定排列。
	order := []string{
		"cloudflare", "fastly", "akamai", "custom",
		"cloudflare_v6", "fastly_v6", "akamai_v6", "custom_v6",
	}
	seenKey := make(map[string]bool, len(split))
	orderedKeys := make([]string, 0, len(split))
	for _, k := range order {
		if len(split[k]) > 0 {
			orderedKeys = append(orderedKeys, k)
			seenKey[k] = true
		}
	}
	var extra []string
	for k, v := range split {
		if len(v) > 0 && !seenKey[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	orderedKeys = append(orderedKeys, extra...)

	var (
		listBuf    bytes.Buffer
		activeTags []string
	)

	for _, tag := range orderedKeys {
		norm, err := NormalizeCIDRs(split[tag])
		if err != nil {
			return nil, nil, fmt.Errorf("分组 %s 存在非法网段：%w", tag, err)
		}
		if len(norm) == 0 {
			continue
		}

		var entryBuf bytes.Buffer
		code := strings.ToUpper(tag)
		writeBytesField(&entryBuf, 1, []byte(code))
		for _, cidrStr := range norm {
			p := netip.MustParsePrefix(cidrStr).Masked()
			addr := p.Addr()
			if addr.Is4In6() {
				addr = addr.Unmap()
			}
			var cidrBuf bytes.Buffer
			writeBytesField(&cidrBuf, 1, addr.AsSlice())
			writeVarintField(&cidrBuf, 2, uint64(p.Bits()))
			writeBytesField(&entryBuf, 2, cidrBuf.Bytes())
		}
		writeBytesField(&listBuf, 1, entryBuf.Bytes())
		activeTags = append(activeTags, tag)
	}

	return listBuf.Bytes(), activeTags, nil
}

// DecodeGeoIPList 解析 V2Ray GeoIPList protobuf 二进制（主要用于校验与单元测试往返验证）。
func DecodeGeoIPList(data []byte) ([]GeoIPGroup, error) {
	var groups []GeoIPGroup
	pos := 0
	for pos < len(data) {
		fieldNum, wireType, n := readTag(data[pos:])
		if n <= 0 {
			return nil, errors.New("GeoIPList protobuf tag 解析失败")
		}
		pos += n
		if fieldNum == 1 && wireType == 2 {
			val, vn := readLenDelimited(data[pos:])
			if vn <= 0 {
				return nil, errors.New("GeoIPList entry 长度非法")
			}
			pos += vn
			g, err := decodeGeoIP(val)
			if err != nil {
				return nil, err
			}
			groups = append(groups, g)
		} else {
			sn := skipField(data[pos:], wireType)
			if sn <= 0 {
				return nil, fmt.Errorf("GeoIPList 跳过未知字段失败 (field=%d, wire=%d)", fieldNum, wireType)
			}
			pos += sn
		}
	}
	return groups, nil
}

func decodeGeoIP(data []byte) (GeoIPGroup, error) {
	var g GeoIPGroup
	pos := 0
	for pos < len(data) {
		fieldNum, wireType, n := readTag(data[pos:])
		if n <= 0 {
			return g, errors.New("GeoIP protobuf tag 解析失败")
		}
		pos += n
		switch {
		case fieldNum == 1 && wireType == 2:
			val, vn := readLenDelimited(data[pos:])
			if vn <= 0 {
				return g, errors.New("GeoIP country_code 长度非法")
			}
			pos += vn
			g.CountryCode = string(val)
		case fieldNum == 2 && wireType == 2:
			val, vn := readLenDelimited(data[pos:])
			if vn <= 0 {
				return g, errors.New("GeoIP cidr 长度非法")
			}
			pos += vn
			c, err := decodeCIDR(val)
			if err != nil {
				return g, err
			}
			g.CIDRs = append(g.CIDRs, c)
		default:
			sn := skipField(data[pos:], wireType)
			if sn <= 0 {
				return g, fmt.Errorf("GeoIP 跳过未知字段失败 (field=%d, wire=%d)", fieldNum, wireType)
			}
			pos += sn
		}
	}
	return g, nil
}

func decodeCIDR(data []byte) (GeoCIDR, error) {
	var c GeoCIDR
	pos := 0
	for pos < len(data) {
		fieldNum, wireType, n := readTag(data[pos:])
		if n <= 0 {
			return c, errors.New("CIDR protobuf tag 解析失败")
		}
		pos += n
		switch {
		case fieldNum == 1 && wireType == 2:
			val, vn := readLenDelimited(data[pos:])
			if vn <= 0 {
				return c, errors.New("CIDR ip 长度非法")
			}
			pos += vn
			c.IP = append([]byte(nil), val...)
		case fieldNum == 2 && wireType == 0:
			v, vn := binary.Uvarint(data[pos:])
			if vn <= 0 {
				return c, errors.New("CIDR prefix varint 非法")
			}
			pos += vn
			c.Prefix = uint32(v)
		default:
			sn := skipField(data[pos:], wireType)
			if sn <= 0 {
				return c, fmt.Errorf("CIDR 跳过未知字段失败 (field=%d, wire=%d)", fieldNum, wireType)
			}
			pos += sn
		}
	}
	if len(c.IP) != 4 && len(c.IP) != 16 {
		return c, fmt.Errorf("CIDR ip 字节长度非法：%d", len(c.IP))
	}
	return c, nil
}

func writeTag(b *bytes.Buffer, fieldNum uint64, wireType uint64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], (fieldNum<<3)|wireType)
	b.Write(tmp[:n])
}

func writeVarintField(b *bytes.Buffer, fieldNum uint64, val uint64) {
	writeTag(b, fieldNum, 0)
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], val)
	b.Write(tmp[:n])
}

func writeBytesField(b *bytes.Buffer, fieldNum uint64, val []byte) {
	writeTag(b, fieldNum, 2)
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(len(val)))
	b.Write(tmp[:n])
	b.Write(val)
}

func readTag(b []byte) (fieldNum uint64, wireType uint64, n int) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, 0, n
	}
	return v >> 3, v & 0x7, n
}

func readLenDelimited(b []byte) ([]byte, int) {
	ln, n := binary.Uvarint(b)
	if n <= 0 {
		return nil, -1
	}
	end := uint64(n) + ln
	if end > uint64(len(b)) {
		return nil, -1
	}
	return b[n:end], int(end)
}

func skipField(b []byte, wireType uint64) int {
	switch wireType {
	case 0: // varint
		_, n := binary.Uvarint(b)
		return n
	case 1: // 64-bit
		if len(b) < 8 {
			return -1
		}
		return 8
	case 2: // length-delimited
		_, n := readLenDelimited(b)
		return n
	case 5: // 32-bit
		if len(b) < 4 {
			return -1
		}
		return 4
	default:
		return -1
	}
}
