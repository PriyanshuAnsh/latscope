package collector

// PrevLen reports the number of retained prev entries.
func (c *Collector) PrevLen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.prev)
}
