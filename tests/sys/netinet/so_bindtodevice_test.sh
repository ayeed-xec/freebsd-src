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

atf_test_case no_mtu
no_mtu_head()
{
	atf_set descr "The option refuses an interface that cannot send"
	atf_set require.user root
}
no_mtu_body()
{
	ifconfig usbus0 >/dev/null 2>&1 || atf_skip "the test needs usbus0"
	atf_check -s exit:1 -e match:"not supported by device" \
	    $(atf_get_srcdir)/so_bindtodevice recv usbus0 4444 0 0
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
	start h lb6 recv ${X}a 4447 2 3 lb6
	jexec p $H send6 - 2001:db8:2::1 4447
	jexec p $H send6 - 2001:db8:1::1 4447
	wait
	atf_check -o inline:"ready\nfrom 2001:db8:1::2\n" cat lb6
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

	# IP_ONESBCAST takes the interface from the address, which is on X.
	atf_check jexec h $H send ${X}a 198.51.100.255 6668 ones
	atf_check -s exit:1 -e match:"Network is unreachable" \
	    jexec h $H send ${Y}a 198.51.100.255 6668 ones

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

atf_test_case no_ipv6 cleanup
no_ipv6_head()
{
	atf_set descr "An interface without IPv6 sends no IPv6 packet"
	atf_set require.user root
}
no_ipv6_body()
{
	kldstat -q -m pflog || atf_skip "the test needs pflog(4)"
	setup
	atf_check -s exit:1 -e match:"Device not configured" \
	    jexec h $H send6 pflog0 2001:db8:1::2 5555
}
no_ipv6_cleanup()
{
	vnet_cleanup
}

udp_received()
{
	jexec $1 netstat -s -p udp | awk '/datagrams? received/ { print $1 }'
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

	# A larger datagram than the MTU of the interface goes in fragments.
	jexec h ifconfig ${Y}a mtu 1300
	n=$(udp_received p)
	atf_check jexec h $H send6 ${Y}a 2001:db8:3::9 5555 1400
	sleep 1
	atf_check_equal $((n + 1)) $(udp_received p)

	# Without the binding, a connected socket goes back to the route on X.
	# An error from the peer must not stop the sender.
	atf_check -o ignore jexec p sysctl net.inet.udp.blackhole=1
	n=$(udp_received p)
	atf_check jexec h $H unbind6 ${Y}a 2001:db8:3::9 5555
	sleep 1
	atf_check_equal $((n + 22)) $(udp_received p)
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

atf_test_case tcp_mtu cleanup
tcp_mtu_head()
{
	atf_set descr "A bound TCP socket uses the MTU of its interface"
	atf_set require.user root
	atf_set require.progs nc
}
tcp_mtu_body()
{
	setup
	# The address is on Y of the peer; the route to it is on X.
	jexec p ifconfig ${Y}b inet 192.0.2.9/32 alias
	atf_check -o ignore jexec h route add -net 192.0.2.0/24 198.51.100.2
	jexec h ifconfig ${Y}a mtu 1000
	jexec p nc -l 192.0.2.9 7778 > /dev/null &
	sleep 1
	atf_check jexec h $H bulk ${Y}a 192.0.2.9 7778
	wait

	# The MTU of the interface becomes smaller on an open connection.
	jexec p nc -l 192.0.2.9 7779 > /dev/null &
	n=$!
	sleep 1
	mkfifo go
	jexec h $H bulk ${Y}a 192.0.2.9 7779 pause < go > out 2>&1 &
	b=$!
	exec 3> go
	for i in 1 2 3 4 5 6 7 8 9 10; do
		grep -q ready out && break
		sleep 0.5
	done
	jexec h ifconfig ${Y}a mtu 600
	echo >&3
	exec 3>&-
	wait $b || atf_fail "bulk: $(cat out)"
	wait $n
}
tcp_mtu_cleanup()
{
	vnet_cleanup
}

atf_test_case tcp_mss cleanup
tcp_mss_head()
{
	atf_set descr "A bound TCP socket offers the MSS of its interface"
	atf_set require.user root
	atf_set require.progs nc
}
tcp_mss_body()
{
	kldstat -q -m if_gif || atf_skip "the test needs if_gif"
	setup
	# A tunnel over Y; its other end has a larger MTU.
	g=$(jexec h ifconfig gif create)
	atf_check jexec h ifconfig $g tunnel 203.0.113.1 203.0.113.2
	atf_check jexec h ifconfig $g inet 192.0.2.1/32 192.0.2.2 mtu 1280 up
	r=$(jexec p ifconfig gif create)
	atf_check jexec p ifconfig $r tunnel 203.0.113.2 203.0.113.1
	atf_check jexec p ifconfig $r inet 192.0.2.2/32 192.0.2.1 mtu 1500 up
	atf_check -o ignore jexec h ping -c 1 192.0.2.2
	# A larger packet needs fragments on Y, and h takes none.
	atf_check -o ignore jexec h sysctl net.inet.ip.maxfragpackets=0
	# The address is behind the tunnel; the route to it is on X.
	jexec p ifconfig lo0 inet 192.0.2.129/32 up
	atf_check -o ignore jexec h route add -net 192.0.2.128/25 198.51.100.2
	truncate -s 65536 data
	jexec p nc -N -l 192.0.2.129 7780 < data > /dev/null &
	sleep 1
	atf_check jexec h $H bulk $g 192.0.2.129 7780 recv
	wait
}
tcp_mss_cleanup()
{
	vnet_cleanup
}

atf_test_case tcp_mtu6 cleanup
tcp_mtu6_head()
{
	atf_set descr "A bound IPv6 TCP socket uses the MTU of its interface"
	atf_set require.user root
	atf_set require.progs nc
}
tcp_mtu6_body()
{
	setup
	jexec p ifconfig ${Y}b inet6 2001:db8:3::9/128 no_dad alias
	atf_check -o ignore jexec h route -6 add -net 2001:db8:3::/64 \
	    2001:db8:1::2
	jexec h ifconfig ${Y}a mtu 1300
	# Fragments cannot hide a segment size that is too large.
	atf_check -o ignore jexec p sysctl net.inet6.ip6.maxfragpackets=0
	jexec p nc -6 -l 2001:db8:3::9 7778 > /dev/null &
	sleep 1
	atf_check jexec h $H bulk ${Y}a 2001:db8:3::9 7778
	wait
}
tcp_mtu6_cleanup()
{
	vnet_cleanup
}

atf_test_case move cleanup
move_head()
{
	atf_set descr "A bound socket sends on an interface after a move"
	atf_set require.user root
}
move_body()
{
	setup
	atf_check ifconfig ${X}a -vnet h
	atf_check -o match:"${X}a: flags" ifconfig ${X}a
	atf_check ifconfig ${X}a vnet h
	jexec h ifconfig ${X}a 198.51.100.1/24 up
	jexec h ifconfig ${X}a inet6 2001:db8:1::1/64 no_dad
	start p r recv - 4444 1 3
	atf_check jexec h $H send ${X}a 198.51.100.2 4444
	wait
	atf_check -o inline:"ready\nfrom 198.51.100.1\n" cat r
	start p r6 recv - 4445 1 3 lb6
	atf_check jexec h $H send6 ${X}a 2001:db8:1::2 4445
	wait
	atf_check -o inline:"ready\nfrom 2001:db8:1::1\n" cat r6
}
move_cleanup()
{
	vnet_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case options
	atf_add_test_case no_mtu
	atf_add_test_case udp_input
	atf_add_test_case output
	atf_add_test_case broadcast
	atf_add_test_case output6
	atf_add_test_case no_ipv6
	atf_add_test_case no_address
	atf_add_test_case onlink
	atf_add_test_case gateway6
	atf_add_test_case reuse
	atf_add_test_case tcp_listen
	atf_add_test_case tcp_mtu
	atf_add_test_case tcp_mss
	atf_add_test_case tcp_mtu6
	atf_add_test_case move
}
