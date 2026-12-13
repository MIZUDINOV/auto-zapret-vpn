package policy

import "dev.zvpn/core/internal/desync"

func desyncParse(id string) (desync.Strategy, error) { return desync.Parse(id) }
