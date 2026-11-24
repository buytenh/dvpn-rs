# dvpn: Overlay network with cryptographic properties

dvpn is an overlay network where each node is reachable via an IPv6 address that is determined by (96 bits of the hash of) its public key, and where each node signs the routing updates it originates into the network-wide routing protocol with its private key, such that impersonation of a node requires possession of that node's private key.  This cryptographically ensures the following properties:

* Traffic from node A to node C can transit through node B only if either A or C has (indirectly or directly) authorized B to forward traffic for it.
* Protection against spoofing is provided by reverse path filtering on every node, such that a packet with a given source address is accepted only from nodes that are authorized to forward traffic for the node that the source address belongs to.
* Protection against traffic interception is similarly provided by only ever sending packets for a given destination address to nodes that are authorized to forward traffic for the node that the destination address belongs to.

These properties allow parties that do not fully trust each other to co-exist in a single overlay network.

Note that while there is encryption of traffic between directly adjacent nodes, there is no end-to-end encryption in dvpn.  This was a conscious design choice, as the wider internet also does not provide inherent end-to-end encryption, and you'll have to make appropriate use of secure protocols (SSH, HTTPS, etc) accordingly.

Work on dvpn began in 2015, and this repository contains the Rust rewrite of the original [implementation in C](https://github.com/buytenh/dvpn/).  Compared to the C version, the Rust version has a number of advantages: higher performance, ingress filtering, monitoring of inter-node round-trip times and feeding of this latency information into the overlay network routing protocol for latency-based routing, tests for most of the core routing protocol logic, etc.

# Getting started

Every node participating in the overlay network needs a unique public/private key pair.  This can be an EC key pair, on a curve with at least 192 group order bits, or an RSA key pair with at least 1024 modulus bits.  EC nodes and RSA nodes can interoperate.

An EC key pair suitable for a dvpn node can be generated as follows:

```
mkdir -p /etc/pki/tls/dvpn
cd /etc/pki/tls/dvpn
(umask 077; openssl ecparam -name secp521r1 -genkey -noout > dvpn.key)
chmod 0400 dvpn.key
openssl ec -in dvpn.key -pubout -out dvpn.pub
chmod 0444 dvpn.pub
```

For two nodes to interconnect, one of the nodes needs to be designated the active node, and the other node will then be the passive node, where the active node will initiate and try to maintain a dvpn connection to the passive node.  If either of the nodes is behind a NAT gateway or is typically offline, it would make sense to designate that node the active node.

The passive node would have an `/etc/dvpn.ini` configuration file that looks something like this:

```
NodeName=passive

[active]
Listen=0.0.0.0:19275
PeerFingerprint=18:27:1b:74:f8:1a:4d:e4:0e:ca:f9:53:8f:2b:19:98:70:e8:ec:08:83:c1:57:86:0b:1d:ce:00:09:0c:b6:05
```

Fill in the key fingerprint of the active node, which can be obtained by running `dvpn --show-key-id-hex /etc/pki/tls/dvpn/dvpn.pub` on the active node.

The active node would have an `/etc/dvpn.ini` that looks something like this:

```
NodeName=active

[passive]
Connect=passive.example.com:19275
PeerFingerprint=59:e5:2c:90:96:0a:68:62:38:0f:ab:44:2e:79:c7:f7:86:30:7c:9a:b9:b0:b2:f0:40:12:43:15:c6:de:16:8e
```

Specify a host name or IP address at which the passive node can be reached, and fill in the key fingerprint of the passive node.

Starting dvpn on both nodes will have the active node establish a connection to the passive node, and, if your systems use systemd-resolved for host name resolution, the nodes should now be able to reach each other via the `active.dvpn` / `passive.dvpn` host names, which will be mapped to the relevant local subnet addresses if the nodes are on the same subnet, or if not, to the relevant overlay network addresses.

If you can't or don't want to use host name resolution via systemd-resolved, you can use `dvpn --mkhosts` on either node to show a list of all nodes in the mesh network along with their overlay network addresses:

```
2001:2f:f953:8f2b:1998:70e8:ec08:83c1 active
2001:2f:ab44:2e79:c7f7:8630:7c9a:b9b0 passive
```

Note how the trailing 96 bits of each IPv6 address are taken from the middle of the corresponding node's key fingerprint.

# Expanding the two-node network

Connectivity on the overlay network is transitive, subject to a caveat that will be discussed below.  This means that having a new node join an existing overlay network only requires peering that node with a single current member of that overlay network.  (Note again that this requires configuring the peering relationship on both the existing member and the new member, as each node needs to be made aware of the other node's key fingerprint.)

The active/passive role is not a node-wide property, but is configured on a per-peer basis, which means that it is possible for a node to be the active peer in one peering relationship while being the passive peer in another.

In reference to the first section of this document, the default behavior for any peering relationship is that the active node authorizes the passive node to forward traffic for it, but not vice versa.  This means that in a topology with all nodes connecting to a central node, any node will be able to reach any other node via the central node, but, for example, in a topology where a single active node connects to two different passive nodes, the passive nodes will not be able to reach each other.

Altering the default traffic forwarding authorization behavior can be done by way of the `PeerType=` configuration file directive.  If you need or want to do this, it would be good to read the relevant documentation for the CSPF routing algorithm, which currently exists only as a comment in the [CSPF route computation code](src/rib/cspf.rs).  (You may also want to read the relevant comments in the [ingress filtering code](src/rib/ingress_filter.rs).)

Note that if you use firewalld, you will want to make sure that it is not configured in `IPv6_rpfilter=strict` mode, as that mode is incompatible with dvpn due to dvpn commonly producing situations where there is asymmetric routing.  The reverse path filtering logic built directly into dvpn has full knowledge of the entire mesh network and can say with certainty whether a given reverse path is valid, unlike the reverse path filtering algorithm built into the Linux kernel which operates based on heuristics.  To avoid the Linux kernel erroneously filtering out legitimate ingress traffic, either disable firewalld or run it in `loose` mode.

# Some useful built-in tools

`dvpn --rttree` displays the shortest-path-first routing tree rooted at the local node, monitoring the mesh network routing database for changes and re-computing and re-displaying the routing tree if relevant changes occur.

`dvpn --mkgraph --spf` is similar, but displays the tree in graphical form.  This display also updates in response to changes in the routing database.  Requires graphviz (`dot`) and `eog` to be installed.

`dvpn --mkgraph` displays the current state of the mesh network with all peering relationships included, not just the edges that lie on the shortest-path tree.

It is possible to display the shortest-path tree rooted at a remote node by specifying the remote node's node name, as follows: `dvpn --mkgraph --spf passive`.

`dvpn --hostmon` shows a list of nodes connected to the mesh network, along with updates to that list as nodes connect to and fall off the network.

`dvpn --rtmon` shows routing table updates as they would be applied to the host kernel's routing table by the dvpn daemon.

`dvpn --dbmon` shows a continuous feed of updates to the mesh network routing database.  Interpreting this feed requires some in-depth understanding of the routing protocol.

# Mesh network routing protocol

The routing protocol used by dvpn is called DGP, which stands for "dvpn routing protocol".  DGP is an eclectic mix of ideas pilfered from other routing protocols.

Ideas stolen from BGP:

* DGP exchanges routing protocol messages over TCP connections between adjacent mesh network participants.

Ideas stolen from OSPF:

* Network topology information is carried in link state advertisments (LSAs) that are exchanged between network participants.  (But in DGP, unlike in OSPF, every LSA is signed by its originator.)
* When a node receives a routing protocol update from a peer, it floods this update to every other adjacent peer.  (Subject to signature and validity and anti-rollback checks.)
* LSAs are used to construct a graph representation of the network, and the Dijkstra algorithm is run on this graph to determine the shortest-path tree rooted at the local node, which then gives us the routing table for the local node.

Ideas stolen from BGP again:

* Each LSA received from or re-advertised to a peer carries along with it an `ADV_PATH`, which is an ordered list of nodes the LSA has passed through to arrive at the local node, and is similar to BGP's `AS_PATH` except that it includes an entry for every single "router" on the propagation path.  Keeping track of this path as an LSA propagates through the mesh network allows quickly and reliably withdrawing a stale LSA when its originating node drops off the network, which is something that OSPF cannot do.
* BGP as deployed on the internet to manage the routing of traffic between Autonomous Systems uses a model of transit, peering and customer relationships that forms the basis of DGP's concept of traffic forwarding authorization.

# Rationale

I originally started working on dvpn, back in 2015, because I wanted to be able to access a number of machines that were behind NAT gateways, and ssh reverse port forwarding proved to be not sufficiently reliable, and there were no satisfying alternatives available at the time.

The original [implementation in C](https://github.com/buytenh/dvpn/) is somewhat messy, due to the fact that I didn't really know what the design was going to look like when I originally started the work, as well as being somewhat buggy and incomplete.

Rather than re-architect the C version based on the insights gained while developing and deploying DGP, I decided to Rewrite It In Rust&trade;, because I do honestly think that Rust is a better language for this sort of application, and because I've only been programming in Rust for a few years now and I wanted to further level up my Rust skills.

Because of the latter reason, I decided against asking an LLM to rewrite the C version in Rust -- although that would have undoubtedly been much faster, I would not have learned nearly as much in the process.

Much like playing a musical instrument, I think that programming is a skill that is acquired and maintained through repeated practice, and because I think that this is a skill that is worth acquiring and maintaining, and because I enjoy the process of cultivating this skill, I aim to practice at least a few hours every day, and rewriting dvpn in Rust by hand, without the use of any AI, neatly fit this aim.  (This does not mean that I am against the use of AI in general -- it just means that using AI would have run against my particular goals for this project.)

As far as I know, dvpn has no users beyond me and a few of my real-life friends, and I am thus not accountable to a large user community, and that is why I took the liberty for dvpn to use some unstable Rust features, and why it doesn't have any sort of release model or release schedule, etc.  I'm open to changing this in the future if dvpn ever becomes popular, although I don't expect that to happen.
