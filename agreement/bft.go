package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"sync"
	"time"

	"go.dedis.ch/kyber/v3/share"
	"go.dedis.ch/kyber/v3/sign/bls"
	"go.dedis.ch/kyber/v3/sign/tbls"
)

// 256B
//var proposal = "67rjj3uzddohdjbd6y9dfu15adippxjq3d9swdm6mepd5h2vmlbk8clu3nk87pczz9vzp0fpf2olmjwpd3twrngzx4k0l4sjor0zm82zuss47kkfxop66khimdgmhewn5s8zwawneer8j6ic54wnqflw72qtmf54ymxwg4yaqfsbx4d77sk3b99016jb7gh3o4foerkynol0wytidwsvg01sec3kerlekll2sqzim0kz0umdh3l4j2qrzbjhq2ieap8a8z7z0lkmki34ztf5y3iik3d4fqtpqkdnkl0yn2w4tm37clqzndqf7sxv5vj8ma7anq8w88041ull3ty8sxnsmpfy2gi8t95570qtwwirddzek6jw7koju9w64w4k16q549ab6ukg8bly8skdcynwo3mhkpt8c32txd3v5m87ktegpkxtcuwmulsusfeycma7p4sv91nttgihappn3vryd7pjdrmx0ajybqze5gbxb5lq7mbh9osco7igecjep9nujxfwfqsm5eqmwak0owbivjcjb3796de74o75ek0t1jtkx9entc3tgf6p42xuwnc3f3cvzvp3b3o8jp0i1r5ogpgwwtu78ucir3xg5b68yeuom3m1fpl1nf285wkj7azwqtrbxj3hnmrrlc7yi64eeqj7l1q18379d7njzt4o0hf7r50twec1fqm9cdsjoqkj1u96f35zvturnhsw772v9q4ln6439i4legjlt4v9pwjr1cxaecn7gwqdsxazt4js28fz8giwl7j7nqse4txhieiz22xvqsefsovfmhz9y41k5z9a76x1ixkf0mxemjs7t8upthunjrwfdh7b55vrnjcf6txedrzpy8q5ahr1e0ythoza1aly0jf1ys3ko06mng49jjzcaojw5e93axpekuuod6uuh9nupq3smeb02n2tu6r060fa8us75i5owxq8annodyhgnc7tqn3746d4wrapwgdweendmiy969mccp5dbtcxkhsn5g1gfykw"

// 0B
var proposal = ""

var P = batch(proposal)

type bft struct {
	Node         Node
	lock         sync.Mutex
	signs        [][]byte
	messagePool1 map[string]bool
	issend       map[int]bool
	isbroadcast  map[int]bool
}

func NewBFT(NodeID, Addr string, Sk *share.PriShare) *bft {
	p := new(bft)
	p.Node.NodeID = NodeID
	p.Node.Addr = Addr
	p.Node.Sk = Sk
	p.messagePool1 = make(map[string]bool)
	p.isbroadcast = make(map[int]bool)
	p.issend = make(map[int]bool)
	return p
}

func (p *bft) handleRequest(data []byte) {
	cmd, content := splitMessage(data)
	switch command(cmd) {
	case COMMIT1:
		p.handleCOMMIT(content)
	}
}

func (p *bft) handleCOMMIT(content []byte) {
	r := new(COMMIT)
	err := json.Unmarshal(content, r)
	if err != nil {
		log.Panic(err)
	}
	if r.QC.B.V <= 100 {
		var flag bool = true
		err1 := tbls.Verify(suite, pubPoly, []byte(r.B.Preb+r.B.P+strconv.Itoa(r.B.V)), r.Sigmai)
		if err1 != nil {
			fmt.Println("err1:", err1, r.B.V)
			flag = false
		}
		if r.QC.B.V >= 0 {
			err2 := bls.Verify(suite, pubPoly.Commit(), []byte(r.QC.B.Preb+r.QC.B.P+strconv.Itoa(r.QC.B.V)), []byte(r.QC.Sigma))
			if err2 != nil {
				fmt.Println("err2:", err2)
				flag = false
			}
		}
		if flag {
			if p.Node.NodeID[1:] != strconv.Itoa(r.B.V%n) {
				if !p.issend[r.B.V] {
					if r.QC.B.V == 99 {
						time2 = time.Since(time1)
						fmt.Println("finish 100 views, cost time(ms): ", time2.Milliseconds())
					}
					sign, _ := tbls.Sign(suite, p.Node.Sk, []byte(r.B.Preb+r.B.P+strconv.Itoa(r.B.V)))
					C := COMMIT{r.QC, r.B, sign, r.Addr}
					b, err := json.Marshal(C)
					if err != nil {
						log.Panic(err)
					}
					message := jointMessage(COMMIT1, b)
					tcpDial(message, r.Addr)
					p.issend[r.B.V] = true
				}
			} else {
				hash := sha256.Sum256(content)
				d := hex.EncodeToString(hash[:])
				if !p.messagePool1[d] && !p.isbroadcast[r.B.V] {
					p.messagePool1[d] = true
					p.signs = append(p.signs, []byte(r.Sigmai))

				}
				p.lock.Lock()
				if !p.isbroadcast[r.B.V] && len(p.signs) >= 2*f+1 {
					fmt.Println(r.B.V)
					mes := []byte(r.B.Preb + r.B.P + strconv.Itoa(r.B.V))
					tsign, _ := tbls.Recover(suite, pubPoly, mes, p.signs, 2*f+1, n)
					if err != nil {
						fmt.Println("errr:", r.B.V, err)
					}
					QC := QC{r.B, tsign}
					hash := sha256.Sum256(mes)
					pre := hex.EncodeToString(hash[:])
					sign, err := tbls.Sign(suite, p.Node.Sk, []byte(pre+P+strconv.Itoa(r.B.V+1)))
					if err != nil {
						fmt.Println(err)
					}
					newB := BLOCK{pre, P, r.B.V + 1, r.B.Deep + 1}
					C := COMMIT{QC, newB, sign, nodeTable[strconv.Itoa((r.B.V+1)%n)].Addr}
					b, err := json.Marshal(C)
					if err != nil {
						log.Panic(err)
					}
					p.broadcast(COMMIT1, b)
					p.isbroadcast[r.B.V] = true
					// if QC.B.V == 0 {
					// 	fmt.Println("finish 100 views, latency(ms): ", (time3-time1)/1000000)
					// }
					p.signs = p.signs[0:0]
				}
				p.lock.Unlock()
			}
		}
	}
}

func (p *bft) broadcast(cmd command, content []byte) {
	for i := range nodeTable {
		message := jointMessage(cmd, content)
		go tcpDial(message, nodeTable[i].Addr)
	}
}
