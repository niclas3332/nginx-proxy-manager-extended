// Package npmimport reads Nginx Proxy Manager data (database and files) into a snapshot.
package npmimport

import "errors"

// Location is one custom location of an NPM proxy host.
type Location struct {
	Path, ForwardScheme, ForwardHost string
	ForwardPort                      int
	ForwardPath, AdvancedConfig      string
	AccessListID                     int
}

type ProxyHost struct {
	ID                                                                                                       int
	Domains                                                                                                  []string
	ForwardScheme, ForwardHost                                                                               string
	ForwardPort, AccessListID, CertificateID                                                                 int
	SSLForced, Caching, BlockExploits, Websockets, HTTP2, HSTS, HSTSSubdomains, TrustForwardedProto, Enabled bool
	AdvancedConfig                                                                                           string
	Locations                                                                                                []Location
}

type RedirectionHost struct {
	ID                                                                           int
	Domains                                                                      []string
	ForwardScheme, ForwardDomain                                                 string
	ForwardCode, CertificateID                                                   int
	PreservePath, SSLForced, BlockExploits, HTTP2, HSTS, HSTSSubdomains, Enabled bool
	AdvancedConfig                                                               string
}

type DeadHost struct {
	ID, CertificateID                               int
	Domains                                         []string
	SSLForced, HTTP2, HSTS, HSTSSubdomains, Enabled bool
	AdvancedConfig                                  string
}

type Stream struct {
	ID, IncomingPort, ForwardPort, CertificateID int
	ForwardHost                                  string
	TCP, UDP, Enabled                            bool
}

type AccessUser struct{ Username, Password string }
type AccessClient struct{ Address, Directive string }

type AccessList struct {
	ID                   int
	Name                 string
	SatisfyAny, PassAuth bool
	Users                []AccessUser
	Clients              []AccessClient
}

type Certificate struct {
	ID                               int
	Provider                         string // letsencrypt | other
	NiceName                         string
	Domains                          []string
	DNSChallenge                     bool
	DNSProvider, DNSCredentials      string
	Email, KeyType                   string
	CertPEM, IntermediatePEM, KeyPEM string
}

type Snapshot struct {
	Engine       string // sqlite | mysql | postgres
	ProxyHosts   []ProxyHost
	Redirections []RedirectionHost
	DeadHosts    []DeadHost
	Streams      []Stream
	AccessLists  []AccessList
	Certificates []Certificate
}

// DBConn describes a MySQL/MariaDB or PostgreSQL server.
type DBConn struct {
	Engine, Host   string // engine mysql | postgres
	Port           int
	User, Password string
	Name           string
}

// ErrDatabase is wrapped by every error of OpenSQLite, OpenServer and ReadDB.
var ErrDatabase = errors.New("npm database unreadable")
