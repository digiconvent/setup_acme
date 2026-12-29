package problem

type Problem struct {
	Status      int
	Type        string `json:"type"`
	Detail      string `json:"detail"`
	Subproblems []struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	} `json:"subproblems"`
}
