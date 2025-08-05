package main

type BLOCK struct {
	Preb string
	P    string
	V    int
	Deep int
}

type QC struct {
	B     BLOCK
	Sigma []byte
}

type COMMIT struct {
	QC     QC
	B      BLOCK
	Sigmai []byte
	Addr   string
}

type NEWVIEW struct {
	QC      QC
	Sigmai1 []byte
	Addr    string
}

const prefixCMDLength = 12

type command string

const (
	COMMIT1  command = "commit"
	NEWVIEW1 command = "newview"
)

func jointMessage(cmd command, content []byte) []byte {
	b := make([]byte, prefixCMDLength)
	for i, v := range []byte(cmd) {
		b[i] = v
	}
	joint := make([]byte, 0)
	joint = append(b, content...)
	return joint
}

func splitMessage(message []byte) (cmd string, content []byte) {
	cmdBytes := message[:prefixCMDLength]
	newCMDBytes := make([]byte, 0)
	for _, v := range cmdBytes {
		if v != byte(0) {
			newCMDBytes = append(newCMDBytes, v)
		}
	}
	cmd = string(newCMDBytes)
	content = message[prefixCMDLength:]
	return
}
