package main

import "testing"

func TestKSTwoSample(t *testing.T) {
	d, p := ksTwoSample([]float64{1, 2, 3, 4, 5}, []float64{1, 2, 3, 4, 5})
	if d != 0 || p < .99 {
		t.Fatalf("identical samples: D=%v p=%v", d, p)
	}
	d, p = ksTwoSample([]float64{1, 2, 3, 4, 5, 6}, []float64{100, 101, 102, 103, 104, 105})
	if d < .99 || p > .01 {
		t.Fatalf("separated samples: D=%v p=%v", d, p)
	}
}
