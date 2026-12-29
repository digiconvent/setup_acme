package session

func indexOfHttpChallenge(offered []challenge) int {
	for index, candidate := range offered {
		if candidate.Type == "http-01" {
			return index
		}
	}
	return -1
}
