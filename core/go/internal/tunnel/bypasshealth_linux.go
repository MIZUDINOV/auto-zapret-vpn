//go:build linux

package tunnel

import (
	"net/netip"

	"dev.zvpn/core/internal/bypass"
	"dev.zvpn/core/internal/policy"
)

func bhKeyOf(k bypass.Key) bhKey { return bhKey{Net: k.Net, Service: k.Service, Group: k.Group} }

// bypassFailed — соединение группы с обходом не состоялось. Учитывается только
// в режиме «Обход»: в «Авто» неудачу ведёт память переходов на сервер.
func (t *Tunnel) bypassFailed(pol *policy.Engine, label policy.Label, dst netip.AddrPort, why string) {
	// Прочие сайты (самообучение) ошибкой на экране не показываем: их много,
	// и неудача одного сайта — не «обход не работает».
	if svc, _ := label.BypassKey(); pol == nil || pol.Config().Mode != policy.ModeDirect || svc == "" || svc == policy.LearnService {
		return
	}
	name := label.Name
	if name == "" {
		name = label.Service
	}
	t.bh.fail(bhKey{Net: t.netKey(), Service: label.Service, Group: label.Group}, name, dst.String()+": "+why)
}

// BypassDown — для zvStats: группы, у которых обход в текущей сети не работает
// («YouTube·video»). Только в режиме «Обход».
func (t *Tunnel) BypassDown() []string {
	if pol := t.cfg.Policy.Load(); pol == nil || pol.Config().Mode != policy.ModeDirect {
		return nil
	}
	return t.bh.Down(t.netKey())
}
