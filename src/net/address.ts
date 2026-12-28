import { BlockList, isIP } from "node:net";

// Special-purpose ranges from the IANA registries. None of them hosts a public website.
const SPECIAL: [string, number][] = [
  ["0.0.0.0", 8], // "this network"
  ["10.0.0.0", 8], // private
  ["100.64.0.0", 10], // carrier NAT, and Alibaba Cloud metadata (100.100.100.200)
  ["127.0.0.0", 8], // loopback
  ["168.63.129.16", 32], // Azure platform endpoint, which looks like a public address
  ["169.254.0.0", 16], // link-local, and AWS, Azure and Google Cloud metadata
  ["172.16.0.0", 12], // private
  ["192.0.0.0", 24], // protocol assignments, and Oracle Cloud metadata (192.0.0.192)
  ["192.0.2.0", 24], // documentation
  ["192.31.196.0", 24], // AS112
  ["192.52.193.0", 24], // multicast tunnelling
  ["192.88.99.0", 24], // old 6to4 relays
  ["192.168.0.0", 16], // private
  ["192.175.48.0", 24], // AS112
  ["198.18.0.0", 15], // benchmarking
  ["198.51.100.0", 24], // documentation
  ["203.0.113.0", 24], // documentation
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4], // reserved and broadcast
  ["2001::", 23], // protocol assignments, including Teredo tunnels
  ["2001:db8::", 32], // documentation
  ["2002::", 16], // 6to4, which can wrap a private IPv4 address
  ["2620:4f:8000::", 48], // AS112
  ["3fff::", 20], // documentation
];

const special = new BlockList();
for (const [network, bits] of SPECIAL) {
  special.addSubnet(network, bits, isIP(network) === 4 ? "ipv4" : "ipv6");
}

// IPv6 websites live in 2000::/3. Refusing the rest covers loopback, link-local, unique-local
// (including fd00:ec2::254 metadata), multicast, NAT64 and IPv4-mapped addresses in one rule.
const globalIPv6 = new BlockList();
globalIPv6.addSubnet("2000::", 3, "ipv6");

const loopback = new BlockList();
loopback.addSubnet("127.0.0.0", 8, "ipv4");
loopback.addAddress("::1", "ipv6");

export function isPublicAddress(ip: string): boolean {
  const version = isIP(ip);
  if (version === 4) return !special.check(ip, "ipv4");
  if (version !== 6 || ip.includes("%")) return false;
  return globalIPv6.check(ip, "ipv6") && !special.check(ip, "ipv6");
}

export function isLoopbackAddress(ip: string): boolean {
  const version = isIP(ip);
  return version !== 0 && !ip.includes("%") && loopback.check(ip, version === 4 ? "ipv4" : "ipv6");
}
