package main

import (
	"fmt"
	"strconv"
	"time"

	"go.dedis.ch/kyber/v3/pairing/bn256"
	"go.dedis.ch/kyber/v3/share"
)

var suite = bn256.NewSuite()
var secret = suite.G1().Scalar().Pick(suite.RandomStream())
var priPoly = share.NewPriPoly(suite.G2(), f+1, secret, suite.RandomStream())
var pubPoly = priPoly.Commit(suite.G2().Point().Base())

var n = getnodecount()
var f = (n - 1) / 3
var time1 time.Time
var time2 time.Duration
var nodeTable map[string]Node

func main() {
	fmt.Println("key paris are being generated...")
	nodeTable = make(map[string]Node)
	for i := 0; i < n; i++ {
		str := strconv.Itoa(i)
		for len(str) < 3 {
			str = "0" + str
		}
		nodeTable[strconv.Itoa(i)] = Node{"N" + strconv.Itoa(i), "127.0.0.1:6" + str, priPoly.Shares(n)[i]}
	}
	for i := 0; i < n; i++ {
		p := NewBFT(nodeTable[strconv.Itoa(i)].NodeID, nodeTable[strconv.Itoa(i)].Addr, nodeTable[strconv.Itoa(i)].Sk)
		go p.tcpListen()
		time.Sleep(100 * time.Millisecond)
	}
	start()
	select {}
}
