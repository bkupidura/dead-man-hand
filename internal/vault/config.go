package vault

import (
	"fmt"
	"log"

	"dmh/internal/crypt"
)

// Validate checks vault component configuration.
func (o *Options) Validate() error {
	if o.SavePath == "" {
		return fmt.Errorf("vault.file is required")
	}
	if o.Key == "" {
		return fmt.Errorf("vault.key is required")
	}
	c, err := crypt.NewAge(o.Key)
	if err != nil {
		return fmt.Errorf("vault.key must be a valid age private key")
	}
	if c.Kind() == "X25519" {
		log.Printf("vault.key is X25519, check https://github.com/bkupidura/dead-man-hand/wiki/Security#use-post-quantum-encryption")
	}
	return nil
}
