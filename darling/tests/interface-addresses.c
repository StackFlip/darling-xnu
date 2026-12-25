// getifaddrs() and NET_RT_IFLIST list the IPv6 addresses of the interfaces, and each query gives its own family.
//
// Cases (each prints PASS or FAIL, exit status is 1 if any failed):
//  loopback:  lo0 has 127.0.0.1, and ::1 with 128 bits if Linux has it.
//  linux:     every IPv6 address that Linux lists for a listed interface is there, with its prefix.
//  scope:     a link-local address carries the index of its interface.
//  family:    a query for one family has no address of the other.
//  index:     a query for one interface has nothing of the others.
//  counters:  the list with counters shows traffic on lo0.
//  sizes:     a buffer that is one byte short gives ENOMEM and stays intact behind its end.
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *name, const char *what)
{
	printf("%s: %s: %s\n", ok ? "PASS" : "FAIL", name, what);
	fflush(stdout);
	failures += !ok;
}

static int prefix_length(const struct sockaddr *mask)
{
	const unsigned char *bytes = ((const struct sockaddr_in6 *)mask)->sin6_addr.s6_addr;
	int length = 0;

	while (length < 128 && (bytes[length / 8] & (0x80 >> (length % 8))))
		length++;
	return length;
}

static const struct ifaddrs *find(const struct ifaddrs *list, unsigned index, int family, const void *address)
{
	for (; list != NULL; list = list->ifa_next) {
		const void *bytes;

		if (list->ifa_addr == NULL || list->ifa_addr->sa_family != family || if_nametoindex(list->ifa_name) != index)
			continue;
		bytes = family == AF_INET ? (const void *)&((const struct sockaddr_in *)list->ifa_addr)->sin_addr
		                          : (const void *)&((const struct sockaddr_in6 *)list->ifa_addr)->sin6_addr;
		if (memcmp(bytes, address, family == AF_INET ? 4 : 16) == 0)
			return list;
	}
	return NULL;
}

// Counts the messages of a query: the interfaces, their addresses by family, and those that belong elsewhere.
struct counts {
	int interfaces, ipv4, ipv6, other_index;
	unsigned long long loopback_packets;
};

static int query(int family, int operation, int index, struct counts *counts)
{
	int name[] = {CTL_NET, PF_ROUTE, 0, family, operation, index};
	size_t size = 0, shorter;
	char *buffer;

	memset(counts, 0, sizeof(*counts));
	if (sysctl(name, 6, NULL, &size, NULL, 0) != 0 || size == 0)
		return -1;
	buffer = malloc(size + 64);
	memset(buffer, 0x5a, size + 64);
	shorter = size - 1;
	errno = 0;
	if (sysctl(name, 6, buffer, &shorter, NULL, 0) == 0 || errno != ENOMEM || buffer[size - 1] != 0x5a)
		return -2;
	if (sysctl(name, 6, buffer, &size, NULL, 0) != 0)
		return -3;
	for (int i = 0; i < 64; i++)
		if (buffer[size + (size_t)i] != 0x5a)
			return -4;
	for (size_t at = 0; at < size;) {
		struct if_msghdr *header = (struct if_msghdr *)(buffer + at);

		if (header->ifm_msglen == 0 || at + header->ifm_msglen > size)
			return -5;
		if (header->ifm_type == RTM_NEWADDR) {
			struct ifa_msghdr *entry = (struct ifa_msghdr *)header;
			struct sockaddr *address = (struct sockaddr *)(entry + 1); // the netmask

			counts->ipv4 += address->sa_family == AF_INET;
			counts->ipv6 += address->sa_family == AF_INET6;
			counts->other_index += index && entry->ifam_index != index;
		} else {
			counts->interfaces++;
			counts->other_index += index && header->ifm_index != index;
			if (header->ifm_type == RTM_IFINFO2 && header->ifm_index == if_nametoindex("lo0"))
				counts->loopback_packets = ((struct if_msghdr2 *)header)->ifm_data.ifi_ipackets;
		}
		at += header->ifm_msglen;
	}
	free(buffer);
	return 0;
}

int main(void)
{
	unsigned loopback = if_nametoindex("lo0");
	struct in_addr ipv4 = {htonl(INADDR_LOOPBACK)};
	struct in6_addr ipv6 = IN6ADDR_LOOPBACK_INIT;
	FILE *linux_list = fopen("/Volumes/SystemRoot/proc/net/if_inet6", "r");
	int expected = 0, found = 0, link_local = 0, scoped = 0, has_loopback = 0, sizes = 1, probe;
	char text[33], name[32];
	unsigned index, prefix, scope, flags;
	const struct ifaddrs *entry;
	struct ifaddrs *list;
	struct counts all, only_ipv4, only_ipv6, one, before, after;
	struct sockaddr_in to = {.sin_len = sizeof(to), .sin_family = AF_INET, .sin_port = htons(9), .sin_addr = ipv4};

	if (getifaddrs(&list) != 0) {
		perror("getifaddrs");
		return 2;
	}
	while (linux_list && fscanf(linux_list, "%32s %x %x %x %x %31s", text, &index, &prefix, &scope, &flags, name) == 6) {
		unsigned char address[16];
		char host_name[IF_NAMESIZE];

		for (int i = 0; i < 16; i++)
			sscanf(text + 2 * i, "%2hhx", &address[i]);
		if (if_indextoname(index, host_name) == NULL || find(list, loopback, AF_INET, &ipv4) == NULL)
			continue;
		expected++;
		has_loopback |= memcmp(address, &ipv6, 16) == 0;
		entry = find(list, index, AF_INET6, address);
		found += entry != NULL && prefix_length(entry->ifa_netmask) == (int)prefix;
	}
	if (linux_list == NULL)
		printf("NOTE: linux: no list of Linux's IPv6 addresses here\n");
	entry = find(list, loopback, AF_INET6, &ipv6);
	check(find(list, loopback, AF_INET, &ipv4) != NULL, "loopback", "127.0.0.1");
	check(!has_loopback || (entry != NULL && prefix_length(entry->ifa_netmask) == 128), "loopback", "::1");
	printf("NOTE: linux: %d of %d\n", found, expected);
	check(found == expected, "linux", "the IPv6 addresses of Linux");
	for (entry = list; entry != NULL; entry = entry->ifa_next) {
		const struct sockaddr_in6 *address = (const struct sockaddr_in6 *)entry->ifa_addr;

		if (address == NULL || address->sin6_family != AF_INET6 || !IN6_IS_ADDR_LINKLOCAL(&address->sin6_addr))
			continue;
		link_local++;
		scoped += address->sin6_scope_id == if_nametoindex(entry->ifa_name) && address->sin6_addr.s6_addr[3] == 0;
	}
	check(scoped == link_local, "scope", "link-local addresses name their interface");
	freeifaddrs(list);

	sizes &= query(0, NET_RT_IFLIST, 0, &all) == 0;
	sizes &= query(AF_INET, NET_RT_IFLIST, 0, &only_ipv4) == 0;
	sizes &= query(AF_INET6, NET_RT_IFLIST, 0, &only_ipv6) == 0;
	sizes &= query(0, NET_RT_IFLIST2, (int)loopback, &one) == 0;
	check(only_ipv4.ipv6 == 0 && only_ipv4.ipv4 == all.ipv4 && all.ipv4 > 0, "family", "IPv4 alone");
	check(only_ipv6.ipv4 == 0 && only_ipv6.ipv6 == all.ipv6 && only_ipv6.interfaces == all.interfaces, "family", "IPv6 alone");
	check(one.interfaces == 1 && one.other_index == 0 && one.ipv4 == 1, "index", "lo0 alone");

	sizes &= query(0, NET_RT_IFLIST2, 0, &before) == 0;
	probe = socket(AF_INET, SOCK_DGRAM, 0);
	for (int i = 0; i < 5; i++)
		sendto(probe, "x", 1, 0, (struct sockaddr *)&to, sizeof(to));
	sizes &= query(0, NET_RT_IFLIST2, 0, &after) == 0;
	check(after.loopback_packets >= before.loopback_packets + 5, "counters", "five packets on lo0");
	check(sizes, "sizes", "every query keeps to its buffer");
	printf("%s\n", failures ? "FAIL" : "PASS");
	return failures != 0;
}
