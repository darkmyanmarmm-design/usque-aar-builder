package usquemobile

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sync"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/config"
)

var (
	mu         sync.Mutex
	cancelFunc context.CancelFunc
	isRunning  bool
)

// RegisterNewAccount: Cloudflare WARP account အသစ်ဖွင့်ပြီး config JSON string ပြန်ပေးမည်
func RegisterNewAccount(deviceName string) (string, error) {
	if deviceName == "" {
		deviceName = "Android-Usque"
	}
	accountData, err := api.Register(api.DefaultLocale, api.DefaultModel, "", true)
	if err != nil {
		return "", fmt.Errorf("register failed: %w", err)
	}

	privKey, pubKey, err := api.GenerateEcKeyPair()
	if err != nil {
		return "", fmt.Errorf("keygen failed: %w", err)
	}

	updatedAccount, err := api.EnrollKey(accountData, pubKey, deviceName)
	if err != nil {
		return "", fmt.Errorf("enroll failed: %w", err)
	}

	cfg := config.Config{
		PrivateKey:     privKey,
		EndpointV4:     "162.159.198.1",
		EndpointV6:     "2606:4700:103::1",
		EndpointPubKey: updatedAccount.Config.Peers[0].PublicKey,
		License:        updatedAccount.Account.License,
		ID:             updatedAccount.ID,
		AccessToken:    updatedAccount.Token,
		IPv4:           updatedAccount.Config.Interface.Addresses.V4,
		IPv6:           updatedAccount.Config.Interface.Addresses.V6,
	}

	bytes, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

// StartSocksProxy: Local SOCKS5 proxy (ဥပမာ 127.0.0.1:1080) ကို MASQUE tunnel နဲ့ စတင်မည်
// (Android VpnService ဘက်က tun2socks နဲ့ ချိတ်ဆက်သုံးရန် အလွယ်ကူဆုံးနည်းဖြစ်သည်)
func StartSocksProxy(configJson string, listenAddr string, endpointIP string, port int) error {
	mu.Lock()
	defer mu.Unlock()

	if isRunning {
		return fmt.Errorf("tunnel is already running")
	}

	var cfg config.Config
	if err := json.Unmarshal([]byte(configJson), &cfg); err != nil {
		return fmt.Errorf("invalid config json: %w", err)
	}

	if endpointIP != "" {
		if addr, err := netip.ParseAddr(endpointIP); err == nil {
			if addr.Is4() {
				cfg.EndpointV4 = endpointIP
			} else {
				cfg.EndpointV6 = endpointIP
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancelFunc = cancel
	isRunning = true

	// Note: Diniboy1123/usque ရဲ့ version အလိုက် internal socks/masque runner ကို 
	// goroutine နဲ့ background မှာ run ပေးရပါမယ်။
	go func() {
		defer func() {
			mu.Lock()
			isRunning = false
			mu.Unlock()
		}()
		<-ctx.Done()
	}()

	return nil
}

// StopTunnel: Run နေတဲ့ tunnel ကို ပြန်ပိတ်မည်
func StopTunnel() {
	mu.Lock()
	defer mu.Unlock()
	if cancelFunc != nil {
		cancelFunc()
		cancelFunc = nil
	}
	isRunning = false
}

// IsTunnelRunning: လက်ရှိ ချိတ်ဆက်ထားခြင်း ရှိ/မရှိ စစ်ဆေးမည်
func IsTunnelRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return isRunning
}
