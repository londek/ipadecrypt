package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/londek/ipadecrypt/internal/appstore"
	"github.com/londek/ipadecrypt/internal/config"
	"github.com/londek/ipadecrypt/internal/credmint"
	"github.com/londek/ipadecrypt/internal/device"
	"github.com/londek/ipadecrypt/internal/testflight"
	"github.com/londek/ipadecrypt/internal/tui"
	"github.com/londek/ipadecrypt/internal/updater"
	"github.com/spf13/cobra"
)

func bootstrapHandler(cmd *cobra.Command, args []string) {
	cfg, paths, err := loadConfigOrDefault(rootDirOverride)
	if err != nil {
		tui.Err("%v", err)
		return
	}

	upd := updater.Start(context.Background(), resolveVersion(), cfg)
	defer upd.Wait()

	if bootstrapArcade {
		if bootstrapReset || bootstrapSkipLogin || bootstrapRemint {
			tui.Err("--arcade can't be combined with --reset, --skip-login or --remint")
			return
		}

		bootstrapArcadeOnly(cfg, paths)

		return
	}

	if bootstrapReset {
		cfg.Apple = config.Apple{}
		cfg.Device = config.Device{Port: 22}
		cfg.TestFlight = config.TestFlight{}

		if err := cfg.Save(); err != nil {
			tui.Err("reset config: %v", err)
			return
		}

		for _, name := range []string{appstore.AnisetteFile, appstore.AccountAnisetteFile} {
			if err := os.Remove(filepath.Join(paths.Root, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				tui.Err("reset Apple authentication state: %v", err)
				return
			}
		}
	}

	// ---- Step 1: App Store sign-in -----------------------------------

	if bootstrapSkipLogin {
		tui.Step(1, 3, "Sign in to the App Store (skipped)")
		tui.Info("skipped - App Store downloads and credential minting are disabled.\nYou can still decrypt a local .ipa if a credential is already cached.")

		tui.Spacer()
		tui.OK("bootstrap complete")

		return
	}

	tui.Step(1, 3, "Sign in to the App Store")
	tui.Info("ipadecrypt needs an Apple ID to download .ipas and to mint your\ndecryption credential. Use the same Apple ID that owns apps on your\njailbroken device. Credentials are stored locally on this machine.")

	account, err := bootstrapSignIn(cfg, paths)
	if err != nil {
		tui.Err("%v", err)
		return
	}

	if account == nil {
		return
	}

	// ---- Step 2: one-time credential mint ----------------------------

	tui.Step(2, 3, "Mint your decryption credential (one-time)")

	dsid := cfg.Apple.DirectoryServicesIdentifier
	if dsid == "" {
		tui.Err("sign-in did not return an account identifier; cannot mint")
		return
	}

	if credentialCached(paths, dsid, false) && !bootstrapRemint {
		tui.OK("credential already cached for this account")
		tui.Info("pass --remint to replace it")

		if !credentialCached(paths, dsid, true) {
			tui.Info("no Apple Arcade credential yet: pass --arcade to mint only that one")
		}
	} else {
		tui.Info("This connects once to your jailbroken device to extract a reusable\n16-byte account key. After this, every decrypt runs offline - no device.")
		tui.Info("Requirements on the device:")
		tui.Bullet("SSH (OpenSSH from Sileo) as root or a sudo user like mobile, reachable over the network or USB")
		tui.Bullet("at least one App Store app bought with this Apple ID, installed")
		tui.Bullet("optionally an Apple Arcade app from this Apple ID, to also decrypt Arcade apps")

		if err := promptMintDevice(cfg); err != nil {
			return
		}

		if err := cfg.Save(); err != nil {
			tui.Err("save config: %v", err)
			return
		}

		if !ensureDeviceReachable(cfg, true) {
			return
		}

		live := tui.NewLive()
		live.Spin("minting credential (one-time)")

		credential, err := credmint.Mint(context.Background(), cfg.Device, dsid, false)
		if err != nil {
			if errors.Is(err, credmint.ErrBinariesUnavailable) {
				live.Fail("this build cannot mint credentials")
				tui.Info("the device binaries aren't compiled into this build; install an official release")

				return
			}

			live.Fail("mint failed: %v", err)

			return
		}

		if err := saveCredential(paths, dsid, false, credential); err != nil {
			live.Fail("cache credential: %v", err)
			return
		}

		live.OK("credential minted and cached")

		mintArcadeCredential(cfg, paths, dsid)
	}

	// ---- Step 3: on-device decrypt fallback readiness ----------------

	verifyDeviceDecryptReady(cfg)
	bootstrapTestFlightSession(cmd.Context(), cfg, paths)

	tui.Spacer()
	tui.OK("bootstrap complete - run `ipadecrypt decrypt <bundle-id|app-store-id|app-store-url|path-to-local-ipa>`")
}

// TestFlight is optional. Secondary authentication can be completed later with
// bootstrap testflight, without repeating App Store or device bootstrap.
func bootstrapTestFlightSession(ctx context.Context, cfg *config.Config, paths *config.Paths) {
	hadSession := cfg.TestFlight.SessionID != "" && cfg.TestFlight.AccountID != ""

	tui.Spacer()
	tui.Info("Checking TestFlight authentication…")

	_, _, _, err := withTestFlightSession(ctx, cfg, paths, false, false, (*testflight.Client).ListApps)
	switch {
	case errors.Is(err, appstore.ErrAuthCodeRequired):
		tui.Info("TestFlight needs verification - skipped.\nRun `ipadecrypt bootstrap testflight` to finish signing in later.")
	case err != nil:
		tui.Info("TestFlight setup skipped: %v\nRun `ipadecrypt bootstrap testflight` to retry later.", err)
	case hadSession:
		tui.OK("TestFlight session ready")
	}
}

// bootstrapArcadeOnly mints just the Apple Arcade credential for the signed-in
// account, e.g. after installing an Arcade app once the regular credential is
// cached. Minting needs only the device and the account's DSID, so it skips the
// App Store sign-in (and its two-factor prompt).
func bootstrapArcadeOnly(cfg *config.Config, paths *config.Paths) {
	tui.Step(1, 1, "Mint your Apple Arcade credential")

	dsid := cfg.Apple.DirectoryServicesIdentifier
	if dsid == "" {
		tui.Err("no Apple account configured")
		tui.Info("run `ipadecrypt bootstrap` first to sign in and mint your credential")

		return
	}

	if err := promptMintDevice(cfg); err != nil {
		return
	}

	if err := cfg.Save(); err != nil {
		tui.Err("save config: %v", err)
		return
	}

	if !ensureDeviceReachable(cfg, true) {
		return
	}

	mintArcadeCredential(cfg, paths, dsid)
}

// mintArcadeCredential mints the account's Apple Arcade credential when an
// Arcade app from it is installed on the device. Only Arcade apps need it, so
// it never fails bootstrap.
func mintArcadeCredential(cfg *config.Config, paths *config.Paths, dsid string) {
	live := tui.NewLive()
	live.Spin("minting Apple Arcade credential")

	credential, err := credmint.Mint(context.Background(), cfg.Device, dsid, true)

	switch {
	case errors.Is(err, credmint.ErrNoArcadeApp):
		live.Stop()
		tui.Info("no Apple Arcade app from this Apple ID is installed - skipped the Arcade credential.\nOnly Arcade apps need it: install one and run `ipadecrypt bootstrap --arcade`.")
	case err != nil:
		live.Fail("Arcade credential mint failed: %v", err)
		tui.Info("regular App Store apps are unaffected; only Apple Arcade apps need this credential")
	default:
		if err := saveCredential(paths, dsid, true, credential); err != nil {
			live.Fail("cache Arcade credential: %v", err)
			return
		}

		live.OK("Apple Arcade credential minted and cached")
	}
}

// verifyDeviceDecryptReady checks that the configured device can serve the
// on-device decrypt fallback - the path that handles apps the offline
// decryptor can't (e.g. an unsupported SINF/SUPF format). It confirms
// AppSync Unified + appinst are present and that the embedded helper uploads
// and execs. It is best-effort: offline decryption works regardless, so a
// missing prerequisite only disables the fallback and never fails bootstrap.
func verifyDeviceDecryptReady(cfg *config.Config) {
	tui.Step(3, 3, "Verify on-device decrypt fallback")

	if cfg.Device.Host == "" && !cfg.Device.USB {
		tui.Info("no device configured - skipping; apps the offline decryptor can't handle won't be decryptable until you set one up")
		return
	}

	tui.Info("A few apps can't be decrypted offline; ipadecrypt falls back to\ndecrypting them on this device. That needs two Sileo packages - offline\ndecryption works without them:")
	tui.Bullet("AppSync Unified   bypasses installd's signature check (repo: https://lukezgd.github.io/repo)")
	tui.Bullet("appinst           installs the patched IPA on the device")

	if !ensureDeviceReachable(cfg, true) {
		tui.Warn("on-device fallback not checked - the device isn't reachable")
		return
	}

	live := tui.NewLive()
	live.Spin("connecting to the device")

	dev, err := device.Connect(context.Background(), cfg.Device)
	if err != nil {
		live.Fail("connect failed: %v", err)
		tui.Info("the on-device fallback won't work until the device is reachable; offline decryption is unaffected")

		return
	}

	defer dev.Close()

	live.OK("connected")

	if err := ensureDeviceSudo(cfg, dev); err != nil {
		tui.Err("sudo as %s failed: %v", cfg.Device.User, err)
		tui.Info("the on-device fallback won't work until sudo does; offline decryption is unaffected")

		return
	}

	missing := 0

	checks := []struct {
		name  string
		probe func() (string, error)
	}{
		{"AppSync Unified", dev.LocateAppSync},
		{"appinst", dev.LocateAppinst},
	}
	for _, c := range checks {
		p, err := c.probe()
		switch {
		case err != nil:
			tui.Err("%s - %v", c.name, err)

			missing++
		case p == "":
			tui.Err("%s - not found", c.name)

			missing++
		default:
			tui.OK("%s → %s", c.name, p)
		}
	}

	live = tui.NewLive()
	live.Spin("uploading decrypt helper")

	helperPath, err := dev.EnsureHelper()
	if err != nil {
		live.Fail("helper upload failed: %v", err)

		missing++
	} else {
		live.Spin("verifying helper can exec")

		if err := dev.VerifyHelper(helperPath); err != nil {
			live.Fail("helper verify failed: %v", err)

			missing++
		} else {
			live.OK("helper ready at %s", helperPath)
		}
	}

	if missing > 0 {
		tui.Warn("on-device fallback not ready (%d issue(s)) - apps that can't be decrypted offline will fail until it's fixed", missing)
		tui.Info("offline decryption is unaffected; this only matters for the few apps it can't handle")

		return
	}

	tui.OK("on-device fallback ready")
}

// bootstrapSignIn runs the interactive App Store login, persisting the
// account into cfg. Returns (nil, nil) when the user aborted a prompt.
func bootstrapSignIn(cfg *config.Config, paths *config.Paths) (*appstore.Account, error) {
	email := cfg.Apple.Email
	password := cfg.Apple.Password

	if email == "" {
		s, err := tui.Prompt("Apple ID email")
		if err != nil {
			return nil, nil
		}

		email = strings.TrimSpace(s)
	}

	if password == "" {
		s, err := tui.PromptPassword("Apple ID password")
		if err != nil {
			return nil, nil
		}

		password = s
	}

	as, err := appstore.New(filepath.Join(paths.Root, "cookies"))
	if err != nil {
		return nil, fmt.Errorf("appstore client: %w", err)
	}

	tui.Info("The first sign-in runs a one-time machine-signing step and can take a few minutes.")

	var (
		account  *appstore.Account
		authCode string
	)

	for attempt := 0; attempt < 3 && account == nil; attempt++ {
		live := tui.NewLive()
		live.ShowElapsed()
		live.Spin("authenticating")

		account, err = as.Login(email, password, authCode, func(stage string) { live.Spin("%s", stage) })
		switch {
		case errors.Is(err, appstore.ErrAuthCodeRequired):
			live.Stop()

			code, perr := tui.Prompt("Apple sent a 6-digit code - enter it")
			if perr != nil {
				return nil, nil
			}

			authCode = strings.TrimSpace(code)

		case err != nil:
			live.Fail("login failed: %v", err)
			return nil, err

		default:
			live.OK("authenticated")
		}
	}

	if account == nil {
		return nil, errors.New("login: 3 two-factor attempts failed")
	}

	cfg.Apple.SetAccount(account)

	appStoreCountry, err := as.CountryCodeFromStoreFront(account.StoreFront)
	if err != nil {
		return nil, fmt.Errorf("resolve appstore country code: %w", err)
	}

	tui.Fields(
		"Apple ID", redact(account.Email),
		"Name", account.Name,
		"Storefront", fmt.Sprintf("%s (%s)", redact(account.StoreFront), redact(appStoreCountry)),
	)

	if err := cfg.Save(); err != nil {
		return nil, fmt.Errorf("save config: %w", err)
	}

	return account, nil
}

// promptMintDevice fills in cfg.Device for the one-time credential mint.
// Returns a non-nil error only to signal a user abort (callers just return).
func promptMintDevice(cfg *config.Config) error {
	if cfg.Device.Host == "" && !cfg.Device.USB {
		idx, err := tui.Select("how is the device connected?", []string{
			"Network (device IP over Wi-Fi)",
			"USB (via iproxy)",
		})
		if err != nil {
			return err
		}

		cfg.Device.USB = idx == 1
	}

	if cfg.Device.USB {
		if cfg.Device.UDID == "" {
			u, err := tui.PromptDefault("device UDID (leave empty if only one is connected)", "")
			if err != nil {
				return err
			}

			cfg.Device.UDID = strings.TrimSpace(u)
		}

		if cfg.Device.Port == 0 {
			cfg.Device.Port = 2222
		}
	} else if cfg.Device.Host == "" {
		s, err := tui.Prompt("device IP/host")
		if err != nil {
			return err
		}

		cfg.Device.Host = strings.TrimSpace(s)
	}

	if cfg.Device.User == "" {
		u, err := tui.PromptDefault("device SSH user (root, or one that can sudo)", "mobile")
		if err != nil {
			return err
		}

		cfg.Device.User = strings.TrimSpace(u)
	}

	if cfg.Device.Auth.Kind == "" {
		idx, err := tui.Select("authentication method", []string{
			"password",
			"SSH public key",
		})
		if err != nil {
			return err
		}

		if idx == 1 {
			cfg.Device.Auth.Kind = "key"
		} else {
			cfg.Device.Auth.Kind = "password"
		}
	}

	switch cfg.Device.Auth.Kind {
	case "key":
		if cfg.Device.Auth.KeyPath == "" {
			p, err := tui.PromptDefault("SSH private key path", "~/.ssh/id_ed25519")
			if err != nil {
				return err
			}

			cfg.Device.Auth.KeyPath = strings.TrimSpace(p)
		}

		if cfg.Device.Auth.KeyPassphrase == "" {
			pass, err := tui.PromptPassword("key passphrase (leave empty if unencrypted)")
			if err != nil {
				return err
			}

			cfg.Device.Auth.KeyPassphrase = pass
		}

		if cfg.Device.Auth.Password == "" && cfg.Device.User != "root" {
			pw, err := tui.PromptPassword("sudo password (leave empty if not needed)")
			if err != nil {
				return err
			}

			cfg.Device.Auth.Password = pw
		}

	default:
		if cfg.Device.Auth.Password == "" {
			pw, err := tui.PromptPassword("device SSH password")
			if err != nil {
				return err
			}

			cfg.Device.Auth.Password = pw
		}
	}

	if cfg.Device.Port == 0 {
		cfg.Device.Port = 22
	}

	return nil
}
