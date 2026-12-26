//go:build race

package dashboard

// raceDetector: the tests run with -race, about ten times slower. The demo
// walk then stops early and its file is not compared (the run without -race
// compares it).
const raceDetector = true
