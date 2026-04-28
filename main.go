package main

import (
	"fmt"
	"log"
	"os"
)

func main() {
	cfg := &BootConfig{
		DBPath:    "./data.db",
		TPMDevice: os.Getenv("TPM_DEVICE"),
	}

	if cfg.TPMDevice == "" {
		cfg.TPMDevice = "/dev/tpmrm0"
	}

	tpmProvider, err := NewTPM(TPM20, cfg.TPMDevice)
	if err != nil {
		log.Printf("TPM error: %v", err)
		return
	}

	database := NewSQLCipher()
	bootHandler := NewBoot(cfg, tpmProvider, database)

	result, err := bootHandler.Run()
	if err != nil {
		log.Printf("Boot error: %v", err)
		return
	}

	if result.FirstBoot {
		fmt.Println("First boot - ID:", result.ID)
	} else {
		fmt.Println("Subsequent boot - ID:", result.ID)
	}
}
