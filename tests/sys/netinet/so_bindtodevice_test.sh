#
# Copyright (c) 2026 Ayeed Shaikh <Ayeed.AI10@race.reva.edu.in>
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
# OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
# HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
# OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
# SUCH DAMAGE.
#

. $(atf_get_srcdir)/../common/vnet.subr

# Two epair(4) pairs between the jail "h" (the host side) and the jail "p"
# (the peer): X is 198.51.100.0/24, Y is 203.0.113.0/24.
setup()
{
	vnet_init
	X=$(vnet_mkepair)
	Y=$(vnet_mkepair)
	vnet_mkjail h ${X}a ${Y}a
	vnet_mkjail p ${X}b ${Y}b
	# The option and the raw socket need the raw socket privilege.
	jail -m name=h allow.raw_sockets=1
	jexec h ifconfig ${X}a 198.51.100.1/24 up
	jexec h ifconfig ${Y}a 203.0.113.1/24 up
	jexec h ifconfig lo0 127.0.0.1/8 up
	jexec p ifconfig ${X}b 198.51.100.2/24 up
	jexec p ifconfig ${Y}b 203.0.113.2/24 up
	jexec h ifconfig ${X}a inet6 2001:db8:1::1/64 no_dad
	jexec h ifconfig ${Y}a inet6 2001:db8:2::1/64 no_dad
	jexec p ifconfig ${X}b inet6 2001:db8:1::2/64 no_dad
	jexec p ifconfig ${Y}b inet6 2001:db8:2::2/64 no_dad
	H=$(atf_get_srcdir)/so_bindtodevice
}

# Start a helper in jail $1 with output to file $2; wait for "ready".
start()
{
	j=$1
	f=$2
	shift 2
	jexec $j $H "$@" > $f &
	for i in 1 2 3 4 5 6 7 8 9 10; do
		grep -q ready $f 2>/dev/null && return
		sleep 0.2
	done
	atf_fail "helper not ready: $*"
}

atf_test_case options cleanup
options_head()
{
	atf_set descr "Set, get and remove SO_BINDTODEVICE; its errors"
	atf_set require.user root
	atf_set require.progs jexec
}
options_body()
{
	setup
	atf_check -s exit:0 jexec h $H options ${X}a
	# The set needs the privilege of a raw socket.
	atf_check -s exit:1 -e match:"Operation not permitted" \
	    jexec -U nobody h $H send ${X}a 198.51.100.2 7
}
options_cleanup()
{
	vnet_cleanup
}

atf_test_case udp_input cleanup
udp_input_head()
{
	atf_set descr "A bound UDP socket gets the datagrams of its interface"
	atf_set require.user root
}
udp_input_body()
{
	setup
	start h bx recv ${X}a 4444 2 3
	start h by recv ${Y}a 4444 2 3
	jexec p $H send - 198.51.100.1 4444
	jexec p $H send - 203.0.113.1 4444
	wait
	atf_check -o inline:"ready\nfrom 198.51.100.2\n" cat bx
	atf_check -o inline:"ready\nfrom 203.0.113.2\n" cat by

	# A socket without the binding gets both (no change).
	start h b recv - 4445 2 3
	jexec p $H send - 198.51.100.1 4445
	jexec p $H send - 203.0.113.1 4445
	wait
	atf_check -o inline:"ready\nfrom 198.51.100.2\nfrom 203.0.113.2\n" \
	    cat b

	# A member of a load balancing group gets only its interface.
	start h lb recv ${X}a 4446 2 3 lb
	jexec p $H send - 203.0.113.1 4446
	jexec p $H send - 198.51.100.1 4446
	wait
	atf_check -o inline:"ready\nfrom 198.51.100.2\n" cat lb
}
udp_input_cleanup()
{
	vnet_cleanup
}

atf_test_case output cleanup
output_head()
{
	atf_set descr "A bound socket sends on its interface, not by the route"
	atf_set require.user root
}
output_body()
{
	setup
	# The route to 198.51.100.0/24 is on X; the bound socket uses Y.
	atf_check jexec h $H send ${Y}a 198.51.100.2 5555
	atf_check jexec h $H ping ${Y}a 198.51.100.3
	atf_check jexec h $H send ${Y}a 198.51.100.4 5555 dontroute
	# SO_DONTROUTE does not use the gateway of a route on Y.
	atf_check -o ignore jexec h route add default 203.0.113.2
	atf_check jexec h $H send ${Y}a 192.0.2.7 5555 dontroute
	atf_check -o match:"192\.0\.2\.7\).*on ${Y}a" jexec h arp -an
	atf_check -o match:"198\.51\.100\.2\).*on ${Y}a" \
	    -o match:"198\.51\.100\.3\).*on ${Y}a" \
	    -o match:"198\.51\.100\.4\).*on ${Y}a" \
	    -o not-match:"198\.51\.100\.[234]\).*on ${X}a" jexec h arp -an
}
output_cleanup()
{
	vnet_cleanup
}

atf_test_case broadcast cleanup
broadcast_head()
{
	atf_set descr "The limited broadcast leaves on the bound interface"
	atf_set require.user root
}
broadcast_body()
{
	setup
	# There is no route to the address (the dhcp case).
	start p bp recv - 6666 1 3
	atf_check jexec h $H send ${Y}a 255.255.255.255 6666 broadcast
	wait
	atf_check -o inline:"ready\nfrom 203.0.113.1\n" cat bp

	# A DHCP client has no address yet.
	jexec h ifconfig ${Y}a inet 203.0.113.1 delete
	start p bn recv - 6667 1 3
	atf_check jexec h $H send ${Y}a 255.255.255.255 6667 broadcast
	wait
	atf_check -o inline:"ready\nfrom 0.0.0.0\n" cat bn
}
broadcast_cleanup()
{
	vnet_cleanup
}

atf_test_case output6 cleanup
output6_head()
{
	atf_set descr "A bound IPv6 socket sends on its interface"
	atf_set require.user root
}
output6_body()
{
	setup
	# The route to 2001:db8:1::2 is on X; the bound socket uses Y.
	atf_check jexec h $H send6 ${Y}a 2001:db8:1::2 5555
	atf_check -o match:"2001:db8:1::2 .* ${Y}a" \
	    -o not-match:"2001:db8:1::2 .* ${X}a" jexec h ndp -an
}
output6_cleanup()
{
	vnet_cleanup
}

udp_received()
{
	jexec $1 netstat -s -p udp | awk '/datagrams? received/ { print $1 }'
}

packets_in()
{
	jexec $1 netstat -I $2 -n -f link | awk 'NR == 2 { print $5 }'
}

atf_test_case no_address cleanup
no_address_head()
{
	atf_set descr "A connected socket needs a local address"
	atf_set require.user root
}
no_address_body()
{
	setup
	jexec h ifconfig ${Y}a inet 203.0.113.1 delete
	atf_check -o ignore jexec h sysctl net.inet.ip.connect_inaddr_wild=1
	atf_check -s exit:1 -e match:"Can't assign requested address" \
	    jexec h $H connect ${Y}a 255.255.255.255 7777
}
no_address_cleanup()
{
	vnet_cleanup
}

atf_test_case onlink cleanup
onlink_head()
{
	atf_set descr "A bound socket reaches a neighbor without a route"
	atf_set require.user root
}
onlink_body()
{
	setup
	# The addresses are on Y of the peer; the routes to them are on X.
	jexec p ifconfig ${Y}b inet 192.0.2.9/32 alias
	jexec p ifconfig ${Y}b inet6 2001:db8:3::9/128 no_dad alias
	atf_check -o ignore jexec h route add -net 192.0.2.0/24 198.51.100.2
	atf_check -o ignore jexec h route -6 add -net 2001:db8:3::/64 \
	    2001:db8:1::2

	# A socket without the binding makes no entry on Y (no change).
	atf_check jexec h $H send - 192.0.2.9 5555
	atf_check jexec h $H send6 - 2001:db8:3::9 5555
	sleep 0.5
	atf_check -o not-match:"192\.0\.2\.9" jexec h arp -an
	atf_check -o not-match:"2001:db8:3::9" jexec h ndp -an

	start p bp recv - 5556 1 3
	atf_check jexec h $H send ${Y}a 192.0.2.9 5556
	wait
	atf_check -o inline:"ready\nfrom 203.0.113.1\n" cat bp
	atf_check -o match:"192\.0\.2\.9.*on ${Y}a" jexec h arp -an

	n=$(udp_received p)
	atf_check jexec h $H send6 ${Y}a 2001:db8:3::9 5555
	sleep 1
	atf_check_equal $((n + 1)) $(udp_received p)
	atf_check -o match:"2001:db8:3::9.*${Y}a" jexec h ndp -an

	# Without the binding, a connected socket goes back to the route on X.
	n=$(packets_in p ${X}b)
	atf_check jexec h $H unbind6 ${Y}a 2001:db8:3::9 5555
	sleep 1
	[ $(($(packets_in p ${X}b) - n)) -ge 20 ] ||
	    atf_fail "the datagrams did not go to ${X}a"
}
onlink_cleanup()
{
	vnet_cleanup
}

atf_test_case gateway6 cleanup
gateway6_head()
{
	atf_set descr "A bound IPv4 socket sends through an IPv6 gateway"
	atf_set require.user root
}
gateway6_body()
{
	setup
	jexec p ifconfig ${Y}b inet 192.0.2.9/32 alias
	atf_check -o ignore jexec h route add -4 192.0.2.0/24 \
	    -inet6 2001:db8:2::2
	start p bp recv - 5556 1 3
	atf_check jexec h $H send ${Y}a 192.0.2.9 5556
	wait
	atf_check -o inline:"ready\nfrom 203.0.113.1\n" cat bp
}
gateway6_cleanup()
{
	vnet_cleanup
}

atf_test_case reuse cleanup
reuse_head()
{
	atf_set descr "A new interface does not get the sockets of an old one"
	atf_set require.user root
}
reuse_body()
{
	setup
	atf_check jexec h ifconfig lo7 create inet 192.0.2.1/32 up
	atf_check jexec h $H reuse lo7 198.51.100.2
}
reuse_cleanup()
{
	vnet_cleanup
}

atf_test_case tcp_listen cleanup
tcp_listen_head()
{
	atf_set descr "A bound TCP listener takes the connections of its link"
	atf_set require.user root
	atf_set require.progs nc
}
tcp_listen_body()
{
	setup
	start h t listen ${X}a 7777 3
	atf_check -s exit:0 -e ignore jexec p nc -z -w 2 198.51.100.1 7777
	atf_check -s not-exit:0 -e ignore jexec p nc -z -w 2 203.0.113.1 7777
	wait
	atf_check -o inline:"ready\nfrom 198.51.100.2\n" cat t
}
tcp_listen_cleanup()
{
	vnet_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case options
	atf_add_test_case udp_input
	atf_add_test_case output
	atf_add_test_case broadcast
	atf_add_test_case output6
	atf_add_test_case no_address
	atf_add_test_case onlink
	atf_add_test_case gateway6
	atf_add_test_case reuse
	atf_add_test_case tcp_listen
}
