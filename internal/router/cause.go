package router

import (
	"maps"
	"slices"
)

// Cause says why the router did not carry a connection or a request, or that it
// carried one. It is a fixed word that programs read. The text for a person is
// made from it (operatorText), never the other way round. The guest sees
// neither: it gets only the code of the reply.
type Cause string

// The first causes are about connections to the outside. A connection to this
// host, another VM or a paired host uses some of them too.
const (
	// Opened: a stream is open. With inspection, both TLS sessions work too.
	// It never means that the program got what it asked for.
	Opened Cause = "opened"

	// Refused by the policy, by a limit or by this host.
	NoRule                   Cause = "no_rule"
	PortNotInRule            Cause = "port_not_in_rule"
	AddressNotAllowed        Cause = "address_not_allowed"
	NameNotAllowed           Cause = "name_not_allowed"
	PortBlocked              Cause = "port_blocked"
	ResolvesToBlockedAddress Cause = "resolves_to_blocked_address"
	InspectionOff            Cause = "inspection_off"
	NetworkingBlocked        Cause = "networking_blocked"
	RateLimited              Cause = "rate_limited"
	BudgetUsed               Cause = "budget_used"
	BudgetUnknown            Cause = "budget_unknown"
	TooManyStreams           Cause = "too_many_streams"
	Malformed                Cause = "malformed"

	// Allowed, but it did not work.
	NameNotFound   Cause = "name_not_found"
	ConnectFailed  Cause = "connect_failed"
	SiteTLSFailed  Cause = "site_tls_failed"
	GuestTLSFailed Cause = "guest_tls_failed"

	// One HTTP request refused on an open, inspected stream.
	MethodNotAllowed  Cause = "method_not_allowed"
	RequestNotAllowed Cause = "request_not_allowed"
	RequestLimit      Cause = "request_limit"
	CredentialRefused Cause = "credential_refused"
	PolicyChanged     Cause = "policy_changed"
)

// Causes that only a route to another VM or a paired host, or a restart asked
// for inside the VM, can have.
const (
	RouteNotAllowed        Cause = "route_not_allowed"
	RouteNeedsEndToEnd     Cause = "route_needs_end_to_end"
	RemoteRouteNotAllowed  Cause = "remote_route_not_allowed"
	PeeringOff             Cause = "peering_off"
	PeerEndorsementMissing Cause = "peer_endorsement_unavailable"
	PeerEndorsementFailed  Cause = "peer_endorsement_failed"
	PeerRefused            Cause = "peer_refused"
	PeerFailed             Cause = "peer_failed"
	PeerNotVerified        Cause = "peer_not_verified"
	RestartRefused         Cause = "restart_refused"
)

// CauseKind groups the causes of connections to the outside.
type CauseKind string

const (
	KindOpened         CauseKind = "opened"
	KindRefused        CauseKind = "refused"
	KindFailed         CauseKind = "failed"
	KindRequestRefused CauseKind = "request_refused"
)

// causes has every Cause of a connection to the outside, with its kind and the
// text that `scuro info` shows. Several causes share one text there: the detail
// view explains it from the policy. The short text is exact, for the table of
// scuro net activity.
var causes = map[Cause]struct {
	kind  CauseKind
	text  string
	short string
}{
	Opened: {KindOpened, "Stream opened. Application response unknown", "Opened"},

	NoRule:                   {KindRefused, "Not allowed by the policy", "No rule for this destination"},
	PortNotInRule:            {KindRefused, "Not allowed by the policy", "Port not in the rule"},
	AddressNotAllowed:        {KindRefused, "Not allowed by the policy", "Address not allowed"},
	NameNotAllowed:           {KindRefused, "Not allowed by the policy", "Name not allowed"},
	PortBlocked:              {KindRefused, "Port is always blocked", "Port always blocked"},
	ResolvesToBlockedAddress: {KindRefused, "Name resolves to a denied address", "Name leads to a blocked address"},
	InspectionOff:            {KindRefused, "Inspection is off on this host", "Inspection is off"},
	NetworkingBlocked:        {KindRefused, "Workload networking is blocked by host controls", "Networking blocked by host controls"},
	RateLimited:              {KindRefused, "Connect rate exceeded", "Too many new connections"},
	BudgetUsed:               {KindRefused, "Byte budget used up", "Byte budget used up"},
	BudgetUnknown:            {KindRefused, "Byte budget unknown after daemon restart", "Byte budget unknown"},
	TooManyStreams:           {KindRefused, "Too many open streams", "Too many open streams"},
	Malformed:                {KindRefused, "Malformed request", "Malformed request"},

	NameNotFound:   {KindFailed, "Could not resolve", "Name not found"},
	ConnectFailed:  {KindFailed, "Could not connect", "Could not connect"},
	SiteTLSFailed:  {KindFailed, "TLS failed between Scuro and the site", "TLS failed between Scuro and the site"},
	GuestTLSFailed: {KindFailed, "TLS failed between the VM and Scuro", "TLS failed between the VM and Scuro"},

	MethodNotAllowed:  {KindRequestRefused, "Method not allowed", "Method not allowed"},
	RequestNotAllowed: {KindRequestRefused, "Request not allowed", "Request not allowed"},
	RequestLimit:      {KindRequestRefused, "Request cap per host reached", "Too many requests"},
	CredentialRefused: {KindRequestRefused, "Credential swap refused", "Credential not sent"},
	PolicyChanged:     {KindRequestRefused, "Policy no longer allows this destination", "Policy changed"},
}

// localTexts has the texts of the causes that are not about the outside.
var localTexts = map[Cause]string{
	RouteNotAllowed:        "Route not allowed",
	RouteNeedsEndToEnd:     "Route needs end-to-end on both VMs",
	RemoteRouteNotAllowed:  "Local remote route not allowed",
	PeeringOff:             "Peering disabled on this host",
	PeerEndorsementMissing: "Peer endorsement unavailable",
	PeerEndorsementFailed:  "Local peer endorsement failed",
	PeerRefused:            "Peer refused the route or listener",
	PeerFailed:             "Peer transport or remote service failed",
	PeerNotVerified:        "Peer identity verification failed",
	RestartRefused:         "Restart refused",
}

// Kind is the group of c, or "" for a cause that is not about the outside.
func (c Cause) Kind() CauseKind { return causes[c].kind }

// SiteCauses returns every Cause of a connection to the outside, sorted.
func SiteCauses() []Cause { return slices.Sorted(maps.Keys(causes)) }

// Text says exactly what happened, in a few words. It is "" for a code that
// this version does not know.
func (c Cause) Text() string { return causes[c].short }

// operatorText is the reason that the operator reads. The guest never sees it.
func (c Cause) operatorText() string {
	if x, ok := causes[c]; ok {
		return x.text
	}
	if t := localTexts[c]; t != "" {
		return t
	}
	return "Refused"
}
