package main

func batch(proposal string) (p string) {
	p = ""
	for i := 0; i < 400; i++ {
		p += proposal
	}
	return p
}
