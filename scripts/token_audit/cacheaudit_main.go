package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	bolt "go.etcd.io/bbolt"
)

type UsageRecord struct {
	ProjectID       string           `json:"project_id"`
	TotalTokens     int64            `json:"total_tokens"`
	InTokens        int64            `json:"in_tokens"`
	OutTokens       int64            `json:"out_tokens"`
	CacheReadTokens int64            `json:"cache_read_tokens"`
	CacheWriteTokens int64           `json:"cache_write_tokens"`
	ByStage         map[string]int64 `json:"by_stage"`
	Calls           int              `json:"calls"`
}

type Project struct {
	ID string `json:"id"`
}
type row struct{ ID string; R UsageRecord }

func main() {
	db, err := bolt.Open(os.Args[1], 0o400, &bolt.Options{Timeout: 5 * time.Second, ReadOnly: true})
	if err != nil { panic(err) }
	defer db.Close()
	var rows []row
	db.View(func(tx *bolt.Tx) error {
		pb := tx.Bucket([]byte("projects")); ub := tx.Bucket([]byte("usage"))
		return pb.ForEach(func(k, v []byte) error {
			var p Project
			if json.Unmarshal(v, &p) == nil && ub != nil {
				if u := ub.Get([]byte(p.ID)); u != nil {
					var r UsageRecord
					if json.Unmarshal(u, &r) == nil { rows = append(rows, row{p.ID, r}) }
				}
			}
			return nil
		})
	})
	sort.Slice(rows, func(i, j int) bool { return rows[i].R.CacheReadTokens > rows[j].R.CacheReadTokens })
	var ti, to, tc int64; var calls int
	for _, r := range rows { ti += r.R.InTokens; to += r.R.OutTokens; tc += r.R.CacheReadTokens; calls += r.R.Calls }
	fmt.Printf("projects=%d calls=%d in=%.1fM out=%.3fM cache_read=%.1fM cache_hit_ratio=%.1f%%\n", len(rows), calls, float64(ti)/1e6, float64(to)/1e6, float64(tc)/1e6, float64(tc)/float64(max(ti,1))*100)
	fmt.Println("--- top 10 by cache read ---")
	for i, r := range rows { if i >= 10 { break }
		fmt.Printf("%s in=%.1fM cache=%.1fM hit=%.0f%% calls=%d\n", r.ID, float64(r.R.InTokens)/1e6, float64(r.R.CacheReadTokens)/1e6, float64(r.R.CacheReadTokens)/float64(max(r.R.InTokens,1))*100, r.R.Calls)
	}
}
func max(a, b int64) int64 { if a > b { return a }; return b }
