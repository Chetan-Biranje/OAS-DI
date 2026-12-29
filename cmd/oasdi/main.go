// Command oasdi provides deterministic local CLI operations for OAS-DI:
// Ed25519 key generation, authorization charter signing/verification,
// scope evaluation, and evidence sealing/tamper verification.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"oas-di/internal/authz"
	"oas-di/internal/evidence"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "oasdi error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: oasdi <keygen|charter|scope|evidence> [flags]")
	}
	switch args[0] {
	case "keygen":
		return cmdKeygen(args[1:])
	case "charter":
		if len(args) < 2 {
			return fmt.Errorf("usage: oasdi charter <sign|verify> [flags]")
		}
		switch args[1] {
		case "sign":
			return cmdCharterSign(args[2:])
		case "verify":
			return cmdCharterVerify(args[2:])
		default:
			return fmt.Errorf("unknown charter subcommand %q", args[1])
		}
	case "scope":
		if len(args) < 2 || args[1] != "check" {
			return fmt.Errorf("usage: oasdi scope check [flags]")
		}
		return cmdScopeCheck(args[2:])
	case "evidence":
		if len(args) < 2 {
			return fmt.Errorf("usage: oasdi evidence <seal|verify> [flags]")
		}
		switch args[1] {
		case "seal":
			return cmdEvidenceSeal(args[2:])
		case "verify":
			return cmdEvidenceVerify(args[2:])
		default:
			return fmt.Errorf("unknown evidence subcommand %q", args[1])
		}
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	pubPath := fs.String("pub", "authority.pub", "output path for hex-encoded Ed25519 public key")
	privPath := fs.String("priv", "authority.key", "output path for hex-encoded Ed25519 private key (0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(*privPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Printf("generated Ed25519 keypair: pub=%s priv=%s\n", *pubPath, *privPath)
	return nil
}

func readHexKey(path string, wantLen int) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("invalid hex key: %w", err)
	}
	if len(k) != wantLen {
		return nil, fmt.Errorf("unexpected key length %d, want %d", len(k), wantLen)
	}
	return k, nil
}

func cmdCharterSign(args []string) error {
	fs := flag.NewFlagSet("charter sign", flag.ContinueOnError)
	payloadPath := fs.String("payload", "", "input CharterPayload JSON path")
	privPath := fs.String("priv", "", "hex Ed25519 private key path")
	outPath := fs.String("out", "charter.signed.json", "output signed charter JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *payloadPath == "" || *privPath == "" {
		return fmt.Errorf("-payload and -priv are required")
	}
	raw, err := os.ReadFile(*payloadPath)
	if err != nil {
		return err
	}
	var payload authz.CharterPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("invalid payload JSON: %w", err)
	}
	priv, err := readHexKey(*privPath, ed25519.PrivateKeySize)
	if err != nil {
		return err
	}
	ch, err := authz.SignCharter(payload, ed25519.PrivateKey(priv))
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(ch, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, append(out, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("signed charter written to %s\n", *outPath)
	return nil
}

func loadCharter(path string) (*authz.AuthorizationCharter, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ch authz.AuthorizationCharter
	if err := json.Unmarshal(b, &ch); err != nil {
		return nil, err
	}
	return &ch, nil
}

func cmdCharterVerify(args []string) error {
	fs := flag.NewFlagSet("charter verify", flag.ContinueOnError)
	chPath := fs.String("charter", "", "signed charter JSON path")
	pubPath := fs.String("pub", "", "hex Ed25519 public key path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *chPath == "" || *pubPath == "" {
		return fmt.Errorf("-charter and -pub are required")
	}
	pub, err := readHexKey(*pubPath, ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	ch, err := loadCharter(*chPath)
	if err != nil {
		return err
	}
	payloadBytes, err := ch.Payload.CanonicalBytes()
	if err != nil {
		return err
	}
	if len(ch.Signature) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pub), payloadBytes, ch.Signature) {
		return fmt.Errorf("invalid charter signature")
	}
	if ch.Revoked {
		return fmt.Errorf("charter is revoked")
	}
	fmt.Printf("OK: valid charter %s (max_level=%s)\n", ch.Payload.AuthID, ch.Payload.MaxLevel)
	return nil
}

func cmdScopeCheck(args []string) error {
	fs := flag.NewFlagSet("scope check", flag.ContinueOnError)
	chPath := fs.String("charter", "", "signed charter JSON path")
	pubPath := fs.String("pub", "", "hex Ed25519 public key path")
	target := fs.String("target", "", "bare hostname or IP to check")
	levelStr := fs.String("level", "L1", "requested assessment level (L1|L2|L3)")
	category := fs.String("category", "", "requested assessment category")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pub, err := readHexKey(*pubPath, ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	ch, err := loadCharter(*chPath)
	if err != nil {
		return err
	}
	lvl, err := authz.ParseLevel(*levelStr)
	if err != nil {
		return err
	}
	eval, err := authz.NewEvaluator(ed25519.PublicKey(pub))
	if err != nil {
		return err
	}
	dec := eval.Evaluate(ch, *target, lvl, *category)
	if !dec.Allowed {
		return fmt.Errorf("DENY: %s", dec.Reason)
	}
	fmt.Printf("ALLOW: %s\n", dec.Reason)
	return nil
}

func cmdEvidenceSeal(args []string) error {
	fs := flag.NewFlagSet("evidence seal", flag.ContinueOnError)
	dir := fs.String("dir", "", "WORM evidence store root directory")
	file := fs.String("file", "", "input evidence file path")
	redact := fs.Bool("redact", true, "apply secret redaction before sealing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" || *file == "" {
		return fmt.Errorf("-dir and -file are required")
	}
	st, err := evidence.NewStore(*dir)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	var ref evidence.SealedRef
	if *redact {
		var rr evidence.RedactResult
		ref, rr, err = st.SealRedacted(string(raw))
		if err != nil {
			return err
		}
		fmt.Printf("SEALED sha256=%s bytes=%d redactions=%d\n", ref.SHA256, ref.ByteLength, rr.Count)
		return nil
	}
	ref, err = st.Seal(strings.NewReader(string(raw)))
	if err != nil {
		return err
	}
	fmt.Printf("SEALED sha256=%s bytes=%d\n", ref.SHA256, ref.ByteLength)
	return nil
}

func cmdEvidenceVerify(args []string) error {
	fs := flag.NewFlagSet("evidence verify", flag.ContinueOnError)
	dir := fs.String("dir", "", "WORM evidence store root directory")
	hash := fs.String("sha256", "", "expected SHA-256 hex digest")
	length := fs.Int64("bytes", -1, "expected byte length")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" || *hash == "" || *length < 0 {
		return fmt.Errorf("-dir, -sha256, and -bytes (>=0) are required")
	}
	st, err := evidence.NewStore(*dir)
	if err != nil {
		return err
	}
	if err := st.Verify(*hash, *length); err != nil {
		return err
	}
	fmt.Printf("OK: evidence %s (%d bytes) integrity verified\n", *hash, *length)
	return nil
}
