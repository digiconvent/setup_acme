package fakeca

func (ca *CA) Directory() string {
	return ca.server.URL + "/directory"
}
