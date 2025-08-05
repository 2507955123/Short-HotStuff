package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"time"

	"go.dedis.ch/kyber/v3/sign/tbls"
)

func start() {
	fmt.Println(" ---------------------------------------------------------------------------------")
	GB := BLOCK{"", "", -1, -1}
	GQC := QC{GB, []byte("")}
	B := BLOCK{"", P, 0, 0}
	sigmai, _ := tbls.Sign(suite, nodeTable["0"].Sk, []byte(B.Preb+B.P+strconv.Itoa(B.V)))
	r := COMMIT{GQC, B, sigmai, nodeTable["0"].Addr}
	br, err := json.Marshal(r)
	if err != nil {
		log.Panic(err)
	}
	broadcast(COMMIT1, br)
	time1 = time.Now()
	fmt.Println("start time:", time1)
}
func broadcast(cmd command, content []byte) {
	for i := range nodeTable {
		message := jointMessage(cmd, content)
		go tcpDial(message, nodeTable[i].Addr)
	}
}
