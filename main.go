package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"io"
	"log"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

func main() {
	isDecrypt := flag.Bool("decrypt", false, "decrypt from stdin to stdout")
	isEncrypt := flag.Bool("encrypt", false, "encrypt from stdin to stdout")
	ageKeyFilename := flag.String("age-key-file", "", "age.key filename")
	passphraseFilename := flag.String("passphrase-file", "", "passphrase filename")
	flag.Parse()

	if err := run(*isDecrypt, *isEncrypt, *ageKeyFilename, *passphraseFilename); err != nil {
		log.Fatal(err)
	}
}

func run(isDecrypt, isEncrypt bool, ageKeyFilename, passphraseFilename string) error {
	if (isDecrypt && isEncrypt) || (!isDecrypt && !isEncrypt) {
		return errors.New("please set one of -decrypt or -encrypt")
	}

	passphrase, err := readPassphrase(passphraseFilename)
	if err != nil {
		return err
	}

	keyFileContent, err := readAgeKeyFile(ageKeyFilename, passphrase)
	if err != nil {
		return err
	}

	ident, err := age.ParseX25519Identity(keyFileContent)
	if err != nil {
		return err
	}

	if isDecrypt {
		dr, err := age.Decrypt(os.Stdin, ident)
		if err != nil {
			return err
		}
		if _, err := io.Copy(os.Stdout, dr); err != nil {
			return err
		}
	}

	if isEncrypt {
		w, err := age.Encrypt(os.Stdout, ident.Recipient())
		if err != nil {
			return err
		}
		if _, err := io.Copy(w, os.Stdin); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
	}

	return nil
}

func readPassphrase(filename string) (string, error) {
	content, err := os.ReadFile(filename)
	if err != nil {
		return "", err
	}
	return string(bytes.TrimSpace(content)), nil
}

const agePrivateKeyPrefix = "AGE-SECRET-KEY-1"

func readAgeKeyFile(filename, passphrase string) (string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return "", err
	}
	defer file.Close()

	ar := armor.NewReader(file)

	ident, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return "", err
	}

	dr, err := age.Decrypt(ar, ident)
	if err != nil {
		return "", err
	}

	var key string
	scanner := bufio.NewScanner(dr)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, agePrivateKeyPrefix) {
			key = line
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return key, nil
}
