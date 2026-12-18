package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/textproto"
	"strconv"
	"time"

	mail "github.com/wneessen/go-mail"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
)

func init() { senders["smtp"] = sendSMTP }

const maxSMTPErrorText = 300

func sendSMTP(ctx context.Context, _ *sendEnv, ch Channel, m Message) error {
	host := ch.Config["host"]
	port, err := strconv.Atoi(ch.Config["port"])
	if err != nil {
		return &SendError{Text: "invalid port", Permanent: true}
	}
	to, err := parseAddresses(ch.Config["to"])
	if err != nil {
		return &SendError{Text: "invalid recipients", Permanent: true}
	}
	opts := []mail.Option{
		mail.WithPort(port),
		mail.WithTimeout(15 * time.Second),
		mail.WithHELO("npme"),
		mail.WithTLSConfig(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}),
	}
	switch ch.Config["security"] {
	case "tls":
		opts = append(opts, mail.WithSSL())
	case "none":
		opts = append(opts, mail.WithTLSPolicy(mail.NoTLS))
	default:
		opts = append(opts, mail.WithTLSPolicy(mail.TLSMandatory))
	}
	if u := ch.Config["username"]; u != "" {
		opts = append(opts, mail.WithSMTPAuth(mail.SMTPAuthAutoDiscover), mail.WithUsername(u), mail.WithPassword(ch.Secrets["password"]))
	}
	client, err := mail.NewClient(host, opts...)
	if err != nil {
		return &SendError{Text: "invalid SMTP settings", Permanent: true}
	}

	msg := mail.NewMsg()
	if err := msg.From(ch.Config["from"]); err != nil {
		return &SendError{Text: "invalid sender address", Permanent: true}
	}
	if err := msg.To(to...); err != nil {
		return &SendError{Text: "invalid recipients", Permanent: true}
	}
	msg.Subject("[npme] " + m.Title)
	msg.SetBodyString(mail.TypeTextPlain, m.Body)
	msg.SetDate()
	msg.SetMessageID()

	// go-mail honours ctx only while dialling; after that a slow server holds the send for up to its 15 s
	// timeout. Return when ctx ends (shutdown, send timeout) and close the connection, so the abandoned send
	// cannot finish later (a duplicate when the delivery is sent again after a restart).
	dialed := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		err := client.DialWithContext(ctx)
		close(dialed)
		if err != nil {
			done <- fmt.Errorf("dial failed: %w", err)
			return
		}
		if ctx.Err() != nil {
			_ = client.Close()
			done <- ctx.Err()
			return
		}
		err = client.Send(msg)
		if cerr := client.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		done <- err
	}()
	select {
	case err = <-done:
	case <-ctx.Done():
		go func() {
			<-dialed
			_ = client.Close()
		}()
		return ctx.Err()
	}
	if err == nil {
		return nil
	}
	return smtpError(err, ch.Secrets)
}

func smtpError(err error, secrets map[string]string) *SendError {
	code := 0
	var se *mail.SendError
	var te *textproto.Error
	switch {
	case errors.As(err, &se) && se.ErrorCode() != 0:
		code = se.ErrorCode()
	case errors.As(err, &te):
		code = te.Code
	}
	if code == 0 {
		return transportError(err)
	}
	text := certs.Scrub(err.Error(), secrets)
	if len(text) > maxSMTPErrorText {
		text = truncateRunes(text, maxSMTPErrorText)
	}
	return &SendError{Text: "SMTP " + strconv.Itoa(code) + ": " + text, Permanent: code >= 500}
}
