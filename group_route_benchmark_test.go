package main

import (
	"fmt"
	"testing"
)

func peerBenchmarkGroup(size int) proxyGroup {
	g := proxyGroup{ID: 7, nodeKey: new([32]byte)}
	for i := 0; i < size; i++ {
		g.NodeIDs = append(g.NodeIDs, int64(i+1))
		g.Upstreams = append(g.Upstreams, fmt.Sprintf("http://account:test@exit-%d.example:1080", i))
	}
	return g
}

// Measure authenticated fixed-node selection, excluding network I/O.
func BenchmarkPeerFixedSelector(b *testing.B) {
	for _, size := range []int{1, 32, 256, 1024} {
		g := peerBenchmarkGroup(size)
		nodes := groupCatalogNodes(g)
		selector := []string{"7 fixed " + nodes[size-1].ID}
		for _, mode := range []string{chainRoundRobin, chainFixed} {
			b.Run(fmt.Sprintf("%s/%d", mode, size), func(b *testing.B) {
				p := g.forPort(groupPort{Port: 9000, Mode: mode, FixedNodeID: int64(size)})
				p.peerNodePositions = lazyPeerNodeIndex(g)
				selectedGroupRoute(p, nil, selector)
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					selected, _, ok := selectedGroupRoute(p, nil, selector)
					if !ok || len(selected.Upstreams) != 1 || selected.Upstreams[0] != g.Upstreams[size-1] {
						b.Fatal("fixed exit selection changed")
					}
				}
			})
		}
	}
}

// Include the cost of installing and first using a new configuration snapshot.
func BenchmarkPeerFixedSelectorCold(b *testing.B) {
	for _, size := range []int{1, 32, 256, 1024} {
		g := peerBenchmarkGroup(size)
		nodes := groupCatalogNodes(g)
		selector := []string{"7 fixed " + nodes[size-1].ID}
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				p := g
				p.peerNodePositions = lazyPeerNodeIndex(g)
				selected, _, ok := selectedGroupRoute(p, nil, selector)
				if !ok || selected.Upstreams[0] != g.Upstreams[size-1] {
					b.Fatal("cold fixed exit selection changed")
				}
			}
		})
	}
}
