// Package nebius calls the Nebius AI Cloud REST API at api.nebius.cloud,
// signed in with a service account's authorized key.
package nebius

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strconv"

	"github.com/locktivity/epack/componentsdk"
)

// Host is the API's host. The access token goes only here and to AuthHost.
const Host = "api.nebius.cloud"

const baseURL = "https://" + Host

// Operation names, one per API call. They count each call in the collector
// result and key the test kit's fault matrix and the trace map, so rename
// one only on purpose.
const (
	OpExchangeToken = "nebius.token.exchange"

	OpGetTenant    = "nebius.tenants.get"
	OpListProjects = "nebius.projects.list"

	OpListFederations      = "nebius.federations.list"
	OpListTenantUsers      = "nebius.tenant_users.list"
	OpListUserProfiles     = "nebius.tenant_users.list_with_attributes"
	OpListGroups           = "nebius.groups.list"
	OpListAccessPermits    = "nebius.access_permits.list"
	OpListGroupMembers     = "nebius.group_memberships.list_members"
	OpListAuthPublicKeys   = "nebius.auth_public_keys.list"
	OpListAccessKeys       = "nebius.access_keys.list"
	OpListStaticKeys       = "nebius.static_keys.list"
	OpListAuditEvents      = "nebius.audit_events.list"
	OpListBuckets          = "nebius.buckets.list"
	OpListSecurityGroups   = "nebius.security_groups.list"
	OpListSecurityRules    = "nebius.security_rules.list"
	OpListPostgresClusters = "nebius.postgresql_clusters.list"
	OpListPostgresBackups  = "nebius.postgresql_backups.list_by_cluster"
	OpListK8sClusters      = "nebius.mk8s_clusters.list"
	OpListDisks            = "nebius.disks.list"
	OpListDiskSnapshots    = "nebius.disk_snapshots.list"
)

// The roles each read needs, in Nebius's own names. security-auditor reads
// configuration across the tenant, and the audit role reads Audit Logs.
const (
	PermissionSecurityAuditor = "security-auditor"
	PermissionAuditEvents     = "auditlogs.audit-event-viewer"
)

// call is one GET the client sends: its path, and for a list, the field its
// answer holds the items in. Nebius names that field after what it holds,
// and leaves it out of an empty answer.
type call struct {
	path       string
	field      string
	permission string
}

var calls = map[string]call{
	OpGetTenant:    {path: "/iam/v1/tenants/", permission: PermissionSecurityAuditor},
	OpListProjects: {path: "/iam/v2/projects", field: "items", permission: PermissionSecurityAuditor},

	OpListFederations:    {path: "/iam/v1/federations", field: "items", permission: PermissionSecurityAuditor},
	OpListTenantUsers:    {path: "/iam/v1/tenant-user-accounts", field: "items", permission: PermissionSecurityAuditor},
	OpListUserProfiles:   {path: "/iam/v1/tenant-user-account-with-attributes", field: "items", permission: PermissionSecurityAuditor},
	OpListGroups:         {path: "/iam/v1/groups", field: "items", permission: PermissionSecurityAuditor},
	OpListAccessPermits:  {path: "/iam/v1/access-permits", field: "items", permission: PermissionSecurityAuditor},
	OpListGroupMembers:   {path: "/iam/v1/group-memberships/list-members", field: "memberships", permission: PermissionSecurityAuditor},
	OpListAuthPublicKeys: {path: "/iam/v1/auth-public-keys", field: "items", permission: PermissionSecurityAuditor},
	OpListAccessKeys:     {path: "/iam/v2/access-keys", field: "items", permission: PermissionSecurityAuditor},
	OpListStaticKeys:     {path: "/iam/v1/static-keys", field: "items", permission: PermissionSecurityAuditor},

	OpListAuditEvents: {path: "/audit/v2/audit-events", field: "items", permission: PermissionAuditEvents},

	OpListBuckets:          {path: "/storage/v1/buckets", field: "items", permission: PermissionSecurityAuditor},
	OpListSecurityGroups:   {path: "/vpc/v1/security-groups", field: "items", permission: PermissionSecurityAuditor},
	OpListSecurityRules:    {path: "/vpc/v1/security-rules", field: "items", permission: PermissionSecurityAuditor},
	OpListPostgresClusters: {path: "/msp/postgresql/v1alpha1/clusters", field: "clusters", permission: PermissionSecurityAuditor},
	OpListPostgresBackups:  {path: "/msp/postgresql/v1alpha1/backups/list-by-cluster", field: "backups", permission: PermissionSecurityAuditor},
	OpListK8sClusters:      {path: "/mk8s/v1/clusters", field: "items", permission: PermissionSecurityAuditor},
	OpListDisks:            {path: "/compute/v1/disks", field: "items", permission: PermissionSecurityAuditor},
	OpListDiskSnapshots:    {path: "/compute/v1/disk-snapshots", field: "items", permission: PermissionSecurityAuditor},
}

const (
	pageSize         = 100
	maxPages         = 1000
	maxResponseBytes = 32 << 20
	maxErrorBytes    = 4 << 10
)

// Client reads one tenant. Its calls go through the client
// componentsdk.NewHTTPClient returns, which retries the calls it can.
type Client struct {
	http  *http.Client
	key   ServiceAccountKey
	token string
}

// NewClient returns a client that signs in with key.
func NewClient(httpClient *http.Client, key ServiceAccountKey) *Client {
	return &Client{http: httpClient, key: key}
}

// Metadata is the part of every Nebius resource the collector keys on.
type Metadata struct {
	ID        string `json:"id"`
	ParentID  string `json:"parentId"`
	Name      string `json:"name"`
	CreatedAt string `json:"createdAt"`
}

// Resource is any Nebius resource, with its metadata decoded and the rest
// kept as the API sent it.
type Resource struct {
	Metadata Metadata        `json:"metadata"`
	Spec     json.RawMessage `json:"spec"`
	Status   json.RawMessage `json:"status"`
}

// Get reads the resource id with the GET named op. A resource with no ID is
// a malformed response.
func (c *Client) Get(ctx context.Context, op, id string) (*Resource, error) {
	var r Resource
	resp, err := c.get(ctx, op, calls[op].path+url.PathEscape(id), &r)
	if err != nil {
		return nil, err
	}
	if r.Metadata.ID == "" {
		return nil, componentsdk.ResponseError(resp, invalidResponse(op, "has no metadata.id"))
	}
	return &r, nil
}

// listOf reads every page of the list named op with query, which names its
// parent, and turns each item into a T with parse. An error from parse names
// the call, so a gap recorded from it does too. It returns the last page's
// response, so a caller that finds the whole list wanting can build an error
// that names the call as well.
func listOf[T any](ctx context.Context, c *Client, op string, query url.Values, parse func(Resource) (T, error)) ([]T, *http.Response, error) {
	raw, resp, err := c.listRaw(ctx, op, query)
	if err != nil {
		return nil, resp, err
	}
	out := make([]T, len(raw))
	for i, r := range raw {
		var item Resource
		if err := json.Unmarshal(r, &item); err != nil {
			return nil, resp, componentsdk.ResponseError(resp, invalidResponse(op, "lists an item that is not an object"))
		}
		if out[i], err = parse(item); err != nil {
			return nil, resp, componentsdk.ResponseError(resp, err)
		}
	}
	return out, resp, nil
}

// listRaw reads every page of the list named op and returns its items as
// the API sent them. A next page token the client already sent stops the
// read.
func (c *Client) listRaw(ctx context.Context, op string, query url.Values) ([]json.RawMessage, *http.Response, error) {
	seen := map[string]bool{}
	items := []json.RawMessage{}
	token := ""
	for range maxPages {
		pageItems, nextRaw, resp, err := c.page(ctx, op, query, pageSize, token)
		if err != nil {
			return nil, resp, err
		}
		items = append(items, pageItems...)
		var next string
		if nextRaw != nil {
			if err := json.Unmarshal(nextRaw, &next); err != nil {
				return nil, resp, componentsdk.ResponseError(resp, invalidResponse(op, "has a nextPageToken that is not a string"))
			}
		}
		if next == "" {
			return items, resp, nil
		}
		if seen[next] {
			return nil, resp, componentsdk.ResponseError(resp, invalidResponse(op, "repeats a page token"))
		}
		seen[next] = true
		token = next
	}
	return nil, nil, componentsdk.CodeError(componentsdk.CodeTooLarge, fmt.Errorf("%s: more than %d pages", op, maxPages))
}

// page reads one page of at most size items of the list named op. The items
// sit in the field calls gives for op, and an answer with no such field is
// an empty page, since Nebius leaves empty lists out. It returns the
// answer's nextPageToken as sent, nil when there is none.
func (c *Client) page(ctx context.Context, op string, query url.Values, size int, token string) ([]json.RawMessage, json.RawMessage, *http.Response, error) {
	call := calls[op]
	q := url.Values{}
	maps.Copy(q, query)
	q.Set("pageSize", strconv.Itoa(size))
	if token != "" {
		q.Set("pageToken", token)
	}
	var answer map[string]json.RawMessage
	resp, err := c.get(ctx, op, call.path+"?"+q.Encode(), &answer)
	if err != nil {
		return nil, nil, resp, err
	}
	if answer == nil {
		return nil, nil, resp, componentsdk.ResponseError(resp, invalidResponse(op, "is not a JSON object"))
	}
	items := []json.RawMessage{}
	if raw, ok := answer[call.field]; ok {
		if err := json.Unmarshal(raw, &items); err != nil || items == nil {
			return nil, nil, resp, componentsdk.ResponseError(resp, invalidResponse(op, "has a "+call.field+" that is not a list"))
		}
	}
	return items, answer["nextPageToken"], resp, nil
}

// anyItem reports whether the list named op holds at least one item, reading
// only a first page of one. It is for a list whose first item answers the
// question, such as whether Audit Logs holds any event in a region.
func (c *Client) anyItem(ctx context.Context, op string, query url.Values) (bool, error) {
	items, _, _, err := c.page(ctx, op, query, 1, "")
	return len(items) > 0, err
}

// get sends a GET named op and decodes the JSON response into out. It
// returns the response, its body read and closed, so a caller that finds the
// body wanting can build an error with componentsdk.ResponseError.
func (c *Client) get(ctx context.Context, op, pathAndQuery string, out any) (*http.Response, error) {
	ctx = componentsdk.WithOperation(ctx, componentsdk.Operation{Name: op, Permission: calls[op].permission})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+pathAndQuery, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes))
		return resp, componentsdk.ResponseError(resp, &APIError{StatusCode: resp.StatusCode, Body: string(body), Header: resp.Header})
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return resp, componentsdk.ResponseError(resp, fmt.Errorf("%s: reading the response: %w", op, err))
	}
	if len(body) > maxResponseBytes {
		return resp, componentsdk.ResponseError(resp, componentsdk.CodeError(componentsdk.CodeTooLarge,
			fmt.Errorf("%s: the response is larger than %d bytes", op, maxResponseBytes)))
	}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(out); err != nil {
		return resp, componentsdk.ResponseError(resp, fmt.Errorf("%s: decoding the response: %w", op, err))
	}
	return resp, nil
}

// VendorCode reads Nebius's own error code from a failed response's body,
// for componentsdk.HTTPOptions.VendorCode. The REST gateway answers with a
// gRPC status, {"code": 7, "message": "...", "details": [...]}, so the code
// is gRPC's, never the message, which can name a resource.
func VendorCode(_ *http.Response, body []byte) string {
	var e struct {
		Code *int `json:"code"`
	}
	if json.Unmarshal(body, &e) != nil || e.Code == nil {
		return ""
	}
	return fmt.Sprintf("grpc_%d", *e.Code)
}

// APIError is a response whose status is not 200.
type APIError struct {
	StatusCode int
	Body       string
	Header     http.Header
}

func (e *APIError) Error() string {
	return fmt.Sprintf("API returned status %d: %s", e.StatusCode, e.Body)
}

// HTTPStatus and HTTPHeader let componentsdk.Classify give the error its
// code, such as permission_denied for a 403 or rate_limited for a 429.
func (e *APIError) HTTPStatus() int         { return e.StatusCode }
func (e *APIError) HTTPHeader() http.Header { return e.Header }

// IsNotFound reports whether err is a 404 from the API.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

func invalidResponse(op, problem string) error {
	return componentsdk.CodeError(componentsdk.CodeInvalidResponse, fmt.Errorf("%s: the response %s", op, problem))
}

// notRead is a value the collector can't place, such as a state it doesn't
// recognize, which could count either way.
func notRead(format string, args ...any) error {
	return componentsdk.CodeError(componentsdk.CodeNotRead, fmt.Errorf(format, args...))
}
