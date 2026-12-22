package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	apitypes "github.com/obot-platform/obot/apiclient/types"
	"github.com/obot-platform/obot/pkg/gateway/types"
	v1 "github.com/obot-platform/obot/pkg/storage/apis/obot.obot.ai/v1"
	"github.com/obot-platform/obot/pkg/system"
	"github.com/obot-platform/obot/pkg/utils"
	"golang.org/x/oauth2"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/storage/value"
	kclient "sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// MCPOAuthPendingStateTTL bounds both pending attempts and temporary challenge batches.
	MCPOAuthPendingStateTTL                                           = 30 * time.Minute
	pendingStateTTL                                                   = MCPOAuthPendingStateTTL
	mcpStaticOAuthTestStatusClaimed apitypes.MCPStaticOAuthTestStatus = "claimed"

	// staticOAuthTestClaimLease bounds how long an admitted provider callback may hold a
	// credential test. A callback fires once per state, so a lapsed claim is never re-admitted:
	// the test is reported as an interrupted failure and the user retries with a fresh test.
	// Keep this above the handler's provider-exchange timeout and far below pendingStateTTL.
	staticOAuthTestClaimLease = 90 * time.Second
)

var (
	mcpOAuthTokenGroupResource = schema.GroupResource{
		Group:    "obot.obot.ai",
		Resource: "mcpoauthtokens",
	}

	mcpOAuthPendingStateGroupResource = schema.GroupResource{
		Group:    "obot.obot.ai",
		Resource: "mcpoauthpendingstates",
	}

	ErrMCPStaticOAuthTestInvalid        = errors.New("invalid static OAuth test proof")
	ErrMCPStaticOAuthCredentialExists   = errors.New("static OAuth credential already exists")
	ErrMCPStaticOAuthCredentialNotFound = errors.New("static OAuth credential does not exist")
	ErrMCPStaticOAuthEncryptionRequired = errors.New("static OAuth credential encryption is required")
	ErrMCPOAuthCatalogCredentialChanged = errors.New("catalog OAuth credential changed")
	ErrMCPOAuthPendingStateInvalid      = errors.New("invalid, expired, or already claimed OAuth state")
	ErrMCPOAuthConnectionRevoked        = errors.New("MCP OAuth connection revoked for user offboarding")
)

type MCPStaticOAuthTestStart struct {
	CallbackState string
	TestState     string
}

type MCPStaticOAuthCredentialClaim struct {
	mcpID, mcpURL, clientID, clientSecret, generation string
}

func MCPStaticOAuthCredentialReady(secrets map[string]string, fixedURL string) bool {
	return secureStringEqual(secrets["MCP_URL"], fixedURL) &&
		strings.TrimSpace(secrets["GENERATION"]) != "" &&
		strings.TrimSpace(secrets["CLIENT_ID"]) != "" &&
		strings.TrimSpace(secrets["CLIENT_SECRET"]) != ""
}

// GetMCPOAuthToken returns the user's grant for the MCP server reached at url through tunnelName, empty for a direct
// connection. A grant obtained through another route is not returned.
func (c *Client) GetMCPOAuthToken(ctx context.Context, userID, mcpID, url, tunnelName string) (*types.MCPOAuthToken, error) {
	return c.getMCPOAuthToken(ctx, c.db.WithContext(ctx), userID, mcpID, url, tunnelName)
}

// getMCPOAuthToken is GetMCPOAuthToken through db, which may be a transaction.
func (c *Client) getMCPOAuthToken(ctx context.Context, db *gorm.DB, userID, mcpID, url, tunnelName string) (*types.MCPOAuthToken, error) {
	var tokens []types.MCPOAuthToken
	err := db.Where("mcp_id = ? AND user_id = ?", mcpID, userID).Find(&tokens).Error
	if err != nil {
		return nil, err
	}

	var token types.MCPOAuthToken
	for _, t := range tokens {
		if t.URL == url {
			token = t
			break
		}
	}

	if token.MCPID == "" {
		// We didn't find a token. If there is only one, then use that one.
		if len(tokens) != 1 {
			return nil, gorm.ErrRecordNotFound
		}

		token = tokens[0]
	}
	if !types.GrantRouteMatches(token.TunnelName, tunnelName) {
		return nil, gorm.ErrRecordNotFound
	}

	if err = c.decryptMCPOAuthToken(ctx, &token); err != nil {
		return nil, fmt.Errorf("failed to decrypt token: %w", err)
	}

	return &token, nil
}

// MCPOAuthDiscoveryRevision separates cached discovery by the caller's current grants.
// Removal, reauthorization, and scope changes affect discovery identity. Token
// values and expiry are excluded; read only grant metadata, never client secrets.
func (c *Client) MCPOAuthDiscoveryRevision(ctx context.Context, userID string, mcpIDs []string) (string, error) {
	var grants []struct {
		MCPID              string
		URL                string
		OAuthAuthRequestID string
		GrantID            string
		Scopes             string
	}
	if len(mcpIDs) > 0 {
		if err := c.db.WithContext(ctx).Model(&types.MCPOAuthToken{}).
			Select("MCPID", "URL", "OAuthAuthRequestID", "GrantID", "Scopes").
			Where("user_id = ? AND mcp_id IN ?", userID, mcpIDs).
			Order("mcp_id").Scan(&grants).Error; err != nil {
			return "", err
		}
	}

	return utils.Digest([]any{userID, grants}), nil
}

func (c *Client) ReplaceMCPOAuthToken(ctx context.Context, userID, mcpID, url, tunnelName, oauthAuthRequestID string, oauthConf *oauth2.Config, token *oauth2.Token, challenge ...string) error {
	return c.saveMCPOAuthToken(ctx, userID, mcpID, url, tunnelName, oauthAuthRequestID, "", "", oauthConf, token, nil, firstChallenge(challenge))
}

func (c *Client) RefreshMCPOAuthToken(ctx context.Context, userID, mcpID, url, tunnelName, grantID string, oauthConf *oauth2.Config, token *oauth2.Token) error {
	return c.saveMCPOAuthToken(ctx, userID, mcpID, url, tunnelName, "", "", "", oauthConf, token, &grantID, "")
}

func firstChallenge(challenge []string) string {
	if len(challenge) > 0 {
		return challenge[0]
	}
	return ""
}

func (c *Client) ReplaceMCPOAuthTokenWithCatalogCredentialGenerationFence(ctx context.Context, userID, mcpID, url, tunnelName, oauthAuthRequestID, catalogEntryName, catalogCredentialGeneration string, oauthConf *oauth2.Config, token *oauth2.Token, challenge ...string) error {
	if catalogEntryName == "" {
		return c.ReplaceMCPOAuthToken(ctx, userID, mcpID, url, tunnelName, oauthAuthRequestID, oauthConf, token, challenge...)
	}
	return c.withCatalogCredentialGenerationFence(ctx, mcpID, url, catalogEntryName, catalogCredentialGeneration, oauthConf, func() error {
		return c.saveMCPOAuthToken(ctx, userID, mcpID, url, tunnelName, oauthAuthRequestID, catalogEntryName, catalogCredentialGeneration, oauthConf, token, nil, firstChallenge(challenge))
	})
}

// RefreshMCPOAuthTokenWithCatalogCredentialGenerationFence stores a refreshed grant only while the
// catalog credential that issued it is still current, so a refresh racing a credential rotation
// cannot persist a token minted under the replaced client.
func (c *Client) RefreshMCPOAuthTokenWithCatalogCredentialGenerationFence(ctx context.Context, userID, mcpID, url, tunnelName, grantID, catalogEntryName, catalogCredentialGeneration string, oauthConf *oauth2.Config, token *oauth2.Token) error {
	if catalogEntryName == "" {
		return c.RefreshMCPOAuthToken(ctx, userID, mcpID, url, tunnelName, grantID, oauthConf, token)
	}
	return c.withCatalogCredentialGenerationFence(ctx, mcpID, url, catalogEntryName, catalogCredentialGeneration, oauthConf, func() error {
		return c.saveMCPOAuthToken(ctx, userID, mcpID, url, tunnelName, "", catalogEntryName, catalogCredentialGeneration, oauthConf, token, &grantID, "")
	})
}

func (c *Client) withCatalogCredentialGenerationFence(ctx context.Context, mcpID, url, catalogEntryName, catalogCredentialGeneration string, oauthConf *oauth2.Config, write func() error) error {
	releaseCatalog, err := c.AcquireCredentialLock(ctx, system.MCPStaticOAuthCatalogMutationLock)
	if err != nil {
		return fmt.Errorf("failed to coordinate catalog OAuth token write with catalog mutation: %w", err)
	}
	defer releaseCatalog()
	releaseCredential, err := c.AcquireCredentialLock(ctx, system.MCPOAuthCredentialName(catalogEntryName))
	if err != nil {
		return fmt.Errorf("failed to coordinate catalog OAuth token write: %w", err)
	}
	defer releaseCredential()
	if err := c.validateCatalogOAuthCredential(ctx, mcpID, url, catalogEntryName, catalogCredentialGeneration, oauthConf); err != nil {
		return ErrMCPOAuthCatalogCredentialChanged
	}
	return write()
}

func (c *Client) ValidateCatalogOAuthToken(ctx context.Context, mcpID, url, catalogEntryName, catalogCredentialGeneration string, oauthConf *oauth2.Config) error {
	releaseCatalog, err := c.AcquireCredentialLock(ctx, system.MCPStaticOAuthCatalogMutationLock)
	if err != nil {
		return fmt.Errorf("failed to coordinate catalog OAuth token read with catalog mutation: %w", err)
	}
	defer releaseCatalog()
	releaseCredential, err := c.AcquireCredentialLock(ctx, system.MCPOAuthCredentialName(catalogEntryName))
	if err != nil {
		return fmt.Errorf("failed to coordinate catalog OAuth token read: %w", err)
	}
	defer releaseCredential()
	return c.validateCatalogOAuthCredential(ctx, mcpID, url, catalogEntryName, catalogCredentialGeneration, oauthConf)
}

func (c *Client) validateCatalogOAuthCredential(ctx context.Context, mcpID, url, catalogEntryName, generation string, oauthConf *oauth2.Config) error {
	currentEntryName, err := c.mcpCatalogEntryName(ctx, mcpID)
	if err != nil || !secureStringEqual(currentEntryName, catalogEntryName) {
		return ErrMCPOAuthCatalogCredentialChanged
	}
	entry, err := c.mcpCatalogEntry(ctx, catalogEntryName)
	if err != nil || entry.Spec.Manifest.RemoteConfig == nil || !secureStringEqual(entry.Spec.Manifest.RemoteConfig.FixedURL, url) {
		return ErrMCPOAuthCatalogCredentialChanged
	}
	credential, err := c.RevealCredential(ctx, []string{system.MCPOAuthCredentialName(catalogEntryName)}, system.StaticOAuthCredentialName)
	if err != nil || !secureStringEqual(credential.Secrets["CLIENT_ID"], oauthConf.ClientID) || !secureStringEqual(credential.Secrets["CLIENT_SECRET"], oauthConf.ClientSecret) ||
		generation == "" || !secureStringEqual(credential.Secrets["GENERATION"], generation) || !secureStringEqual(credential.Secrets["MCP_URL"], url) {
		return ErrMCPOAuthCatalogCredentialChanged
	}
	return nil
}

func (c *Client) CatalogEntryForCurrentOAuthCredential(ctx context.Context, userID, mcpID, url, tunnelName string, oauthConf *oauth2.Config) (string, error) {
	if c.storageClient == nil {
		return "", nil
	}
	entryName, err := c.mcpCatalogEntryName(ctx, mcpID)
	if err != nil {
		return "", err
	}
	if entryName == "" {
		return "", nil
	}
	releaseCatalog, err := c.AcquireCredentialLock(ctx, system.MCPStaticOAuthCatalogMutationLock)
	if err != nil {
		return "", fmt.Errorf("failed to coordinate legacy catalog OAuth token read with catalog mutation: %w", err)
	}
	defer releaseCatalog()
	releaseCredential, err := c.AcquireCredentialLock(ctx, system.MCPOAuthCredentialName(entryName))
	if err != nil {
		return "", fmt.Errorf("failed to coordinate catalog OAuth token read: %w", err)
	}
	defer releaseCredential()
	entry, err := c.mcpCatalogEntry(ctx, entryName)
	if err != nil || entry.Spec.Manifest.RemoteConfig == nil || !secureStringEqual(entry.Spec.Manifest.RemoteConfig.FixedURL, url) {
		return "", ErrMCPOAuthCatalogCredentialChanged
	}
	if entry.Spec.Manifest.RemoteConfig.StaticOAuthRequired {
		return "", ErrMCPOAuthCatalogCredentialChanged
	}
	if _, err := c.GetMCPOAuthToken(ctx, userID, mcpID, url, tunnelName); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", ErrMCPOAuthCatalogCredentialChanged
		}
		return "", err
	}
	credential, err := c.RevealCredential(ctx, []string{system.MCPOAuthCredentialName(entryName)}, system.StaticOAuthCredentialName)
	if err != nil {
		if _, ok := errors.AsType[CredentialNotFoundError](err); ok {
			return "", nil
		}
		return "", err
	}
	if !secureStringEqual(credential.Secrets["CLIENT_ID"], oauthConf.ClientID) || !secureStringEqual(credential.Secrets["CLIENT_SECRET"], oauthConf.ClientSecret) {
		return "", ErrMCPOAuthCatalogCredentialChanged
	}
	return entryName, nil
}

// saveMCPOAuthToken is the single write path for MCP OAuth grants. It holds the
// per-user connection lock and refuses a revoked connection before upstream's
// grant-preserving transaction runs, so a callback or refresh racing a revoke
// cannot resurrect the grant.
func (c *Client) saveMCPOAuthToken(ctx context.Context, userID, mcpID, url, tunnelName, oauthAuthRequestID, catalogEntryName, generation string, oauthConf *oauth2.Config, token *oauth2.Token, refreshGrantID *string, challenge string) error {
	release, err := c.AcquireCredentialLock(ctx, mcpOAuthUserConnectionLock(userID, mcpID))
	if err != nil {
		return err
	}
	defer release()
	var revoked int64
	if err := c.db.WithContext(ctx).Model(&types.MCPOAuthRevokedConnection{}).Where("user_id = ? AND mcp_id = ?", userID, mcpID).Count(&revoked).Error; err != nil {
		return err
	}
	if revoked != 0 {
		return ErrMCPOAuthConnectionRevoked
	}
	return c.saveMCPOAuthTokenIn(ctx, c.db.WithContext(ctx), userID, mcpID, url, tunnelName, oauthAuthRequestID, catalogEntryName, generation, oauthConf, token, refreshGrantID, challenge)
}

// saveMCPOAuthTokenIn is saveMCPOAuthToken through db, which may be a transaction, in which it saves the token in a
// nested one.
func (c *Client) saveMCPOAuthTokenIn(ctx context.Context, db *gorm.DB, userID, mcpID, url, tunnelName, oauthAuthRequestID, catalogEntryName, generation string, oauthConf *oauth2.Config, token *oauth2.Token, refreshGrantID *string, challenge string) error {
	t := &types.MCPOAuthToken{
		GrantID:                     rand.Text(),
		UpstreamChallenge:           challenge,
		UserID:                      userID,
		MCPID:                       mcpID,
		URL:                         url,
		TunnelName:                  &tunnelName,
		CatalogEntryName:            catalogEntryName,
		CatalogCredentialGeneration: generation,
		OAuthAuthRequestID:          oauthAuthRequestID,
		AccessToken:                 token.AccessToken,
		TokenType:                   token.TokenType,
		RefreshToken:                token.RefreshToken,
		Expiry:                      token.Expiry,
		ExpiresIn:                   token.ExpiresIn,
		ClientID:                    oauthConf.ClientID,
		ClientSecret:                oauthConf.ClientSecret,
		Endpoint:                    oauthConf.Endpoint,
		RedirectURL:                 oauthConf.RedirectURL,
		Scopes:                      strings.Join(oauthConf.Scopes, " ")}

	if err := c.encryptMCPOAuthToken(ctx, t); err != nil {
		return fmt.Errorf("failed to encrypt token: %w", err)
	}

	if err := db.Transaction(func(tx *gorm.DB) error {
		// Insert first so concurrent callbacks also serialize when no grant exists yet.
		if refreshGrantID == nil {
			result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(t)
			if result.Error != nil || result.RowsAffected == 1 {
				return result.Error
			}
		}

		var current types.MCPOAuthToken
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Select("URL", "TunnelName", "AuthURL", "TokenURL", "Scopes", "GrantID", "OAuthAuthRequestID", "UpstreamChallenge", "CatalogEntryName", "CatalogCredentialGeneration", "AuthorizedBy", "AuthorizedAt", "InvalidatedAt", "InvalidReason").
			Where("user_id = ? AND mcp_id = ?", userID, mcpID).Take(&current).Error; err != nil {
			if refreshGrantID != nil && errors.Is(err, gorm.ErrRecordNotFound) {
				return fmt.Errorf("%w: it was revoked", ErrMCPOAuthGrantChanged)
			}
			return err
		}

		// A callback or refresh started before another grant must not erase its permissions.
		if current.URL == url && types.GrantRouteMatches(current.TunnelName, tunnelName) && current.AuthURL == oauthConf.Endpoint.AuthURL && current.TokenURL == oauthConf.Endpoint.TokenURL {
			for scope := range strings.FieldsSeq(current.Scopes) {
				if !slices.Contains(oauthConf.Scopes, scope) {
					return fmt.Errorf("upstream OAuth permissions changed; start a new authorization")
				}
			}
		}

		if refreshGrantID != nil {
			if current.GrantID != *refreshGrantID || current.URL != url || !types.GrantRouteMatches(current.TunnelName, tunnelName) {
				return fmt.Errorf("%w: it was authorized again", ErrMCPOAuthGrantChanged)
			}
			// A grant marked invalid stays invalid until it is authorized again; a refresh never revives it.
			if current.InvalidatedAt != nil {
				return fmt.Errorf("%w: it is invalid", ErrMCPOAuthGrantChanged)
			}

			t.GrantID = current.GrantID
			t.OAuthAuthRequestID = current.OAuthAuthRequestID
			t.UpstreamChallenge = current.UpstreamChallenge
			// A refresh keeps the grant's catalog binding; only an authorization callback rebinds it.
			t.CatalogEntryName = current.CatalogEntryName
			t.CatalogCredentialGeneration = current.CatalogCredentialGeneration
			t.AuthorizedBy = current.AuthorizedBy
			t.AuthorizedAt = current.AuthorizedAt
		}

		return tx.Save(t).Error
	}); err != nil {
		return err
	}

	return c.triggerMCPOAuthTokenChange(ctx, mcpID)
}

func (c *Client) mcpCatalogEntryName(ctx context.Context, mcpID string) (string, error) {
	if c.storageClient == nil {
		return "", fmt.Errorf("storage client is unavailable")
	}
	var server v1.MCPServer
	if err := c.storageClient.Get(ctx, kclient.ObjectKey{Namespace: system.DefaultNamespace, Name: mcpID}, &server); err == nil {
		return server.Spec.MCPServerCatalogEntryName, nil
	} else if !apierrors.IsNotFound(err) {
		return "", err
	}
	var instance v1.MCPServerInstance
	if err := c.storageClient.Get(ctx, kclient.ObjectKey{Namespace: system.DefaultNamespace, Name: mcpID}, &instance); err == nil {
		return instance.Spec.MCPServerCatalogEntryName, nil
	} else if !apierrors.IsNotFound(err) {
		return "", err
	}
	return "", apierrors.NewNotFound(v1.SchemeGroupVersion.WithResource("mcpservers").GroupResource(), mcpID)
}

func (c *Client) mcpCatalogEntry(ctx context.Context, entryName string) (*v1.MCPServerCatalogEntry, error) {
	if c.storageClient == nil {
		return nil, fmt.Errorf("storage client is unavailable")
	}
	var entry v1.MCPServerCatalogEntry
	if err := c.storageClient.Get(ctx, kclient.ObjectKey{Namespace: system.DefaultNamespace, Name: entryName}, &entry); err != nil {
		return nil, err
	}
	return &entry, nil
}

// CopyMCPOAuthTokens preserves a migrated connection's upstream authorization.
// Existing destination tokens take precedence, including tokens refreshed after
// a partially completed migration.
func (c *Client) CopyMCPOAuthTokens(ctx context.Context, userID, sourceID, targetID string) error {
	release, err := c.AcquireCredentialLock(ctx, mcpOAuthUserConnectionLock(userID, targetID))
	if err != nil {
		return err
	}
	defer release()
	var revoked int64
	if err := c.db.WithContext(ctx).Model(&types.MCPOAuthRevokedConnection{}).Where("user_id = ? AND mcp_id = ?", userID, targetID).Count(&revoked).Error; err != nil {
		return err
	}
	if revoked != 0 {
		return ErrMCPOAuthConnectionRevoked
	}
	var tokens []types.MCPOAuthToken
	if err := c.db.WithContext(ctx).Where("mcp_id = ? AND user_id = ?", sourceID, userID).Find(&tokens).Error; err != nil {
		return err
	}
	if len(tokens) == 0 || sourceID == targetID {
		return nil
	}
	for i := range tokens {
		if err := c.decryptMCPOAuthToken(ctx, &tokens[i]); err != nil {
			return fmt.Errorf("failed to decrypt source MCP OAuth token: %w", err)
		}
		tokens[i].MCPID = targetID
		if err := c.encryptMCPOAuthToken(ctx, &tokens[i]); err != nil {
			return fmt.Errorf("failed to encrypt destination MCP OAuth token: %w", err)
		}
	}
	if err := c.db.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&tokens).Error; err != nil {
		return err
	}
	return c.triggerMCPOAuthTokenChange(ctx, targetID)
}

func (c *Client) DeleteMCPOAuthTokenForURL(ctx context.Context, userID, mcpID, mcpURL string) error {
	if err := c.db.WithContext(ctx).Delete(&types.MCPOAuthToken{}, "user_id = ? AND mcp_id = ? AND (url = ? OR url = ?)", userID, mcpID, mcpURL, "").Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	return c.triggerMCPOAuthTokenChange(ctx, mcpID)
}

func (c *Client) DeleteMCPOAuthTokens(ctx context.Context, userID, mcpID string) error {
	if err := c.db.WithContext(ctx).Delete(&types.MCPOAuthToken{}, "user_id = ? AND mcp_id = ?", userID, mcpID).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	return c.triggerMCPOAuthTokenChange(ctx, mcpID)
}

func mcpOAuthUserConnectionLock(userID, mcpID string) string {
	return "mcp-oauth-user-connection:" + userID + ":" + mcpID
}

// RevokeMCPOAuthConnections fences and deletes only the target user's grants
// for the vMCP connection IDs resolved by the caller. Repeating it also retries
// notifications after a post-commit failure.
func (c *Client) RevokeMCPOAuthConnections(ctx context.Context, userID string, mcpIDs []string) error {
	ids := slices.Compact(slices.Sorted(slices.Values(mcpIDs)))
	if len(ids) == 0 {
		return nil
	}
	locks := make([]string, 0, len(ids))
	for _, id := range ids {
		locks = append(locks, mcpOAuthUserConnectionLock(userID, id))
	}
	release, err := c.AcquireCredentialLocks(ctx, locks...)
	if err != nil {
		return err
	}
	defer release()
	if err := c.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, id := range ids {
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&types.MCPOAuthRevokedConnection{UserID: userID, MCPID: id}).Error; err != nil {
				return err
			}
		}
		if err := tx.Delete(&types.MCPOAuthPendingState{}, "user_id = ? AND mcp_id IN ?", userID, ids).Error; err != nil {
			return err
		}
		return tx.Delete(&types.MCPOAuthToken{}, "user_id = ? AND mcp_id IN ?", userID, ids).Error
	}); err != nil {
		return err
	}
	return c.triggerMCPOAuthTokenChanges(ctx, ids)
}

func (c *Client) DeleteMCPOAuthTokenForAllUsers(ctx context.Context, mcpID string) error {
	if err := c.db.WithContext(ctx).Delete(&types.MCPOAuthToken{}, "mcp_id = ?", mcpID).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	return c.triggerMCPOAuthTokenChange(ctx, mcpID)
}

func (c *Client) triggerMCPOAuthTokenChange(ctx context.Context, mcpID string) error {
	// A vMCP preconfigured OAuth grant's MCPID is "<vmcpID>/<componentID>", which names no MCPServer.
	if mcpID == "" || strings.Contains(mcpID, "/") || c.mcpOAuthTokenTrigger == nil {
		return nil
	}
	return c.mcpOAuthTokenTrigger(ctx, mcpID)
}

// Pending state methods

func (c *Client) CreateMCPStaticOAuthTest(ctx context.Context, userID, mcpID, mcpURL, verifier string, oauthConf *oauth2.Config) (MCPStaticOAuthTestStart, error) {
	return c.CreateMCPStaticOAuthTestForResource(ctx, userID, mcpID, mcpURL, mcpURL, verifier, oauthConf)
}

func (c *Client) CreateMCPStaticOAuthTestForResource(ctx context.Context, userID, mcpID, mcpURL, resourceURL, verifier string, oauthConf *oauth2.Config) (MCPStaticOAuthTestStart, error) {
	start := MCPStaticOAuthTestStart{CallbackState: strings.ToLower(rand.Text()), TestState: strings.ToLower(rand.Text())}
	ps := &types.MCPOAuthPendingState{
		HashedState:              hashMCPStaticOAuthValue(start.CallbackState),
		State:                    start.CallbackState,
		StaticOAuthTestStateHash: hashMCPStaticOAuthValue(start.TestState),
		Verifier:                 verifier,
		UserID:                   userID,
		MCPID:                    mcpID,
		URL:                      mcpURL,
		ResourceURL:              resourceURL,
		ClientID:                 oauthConf.ClientID,
		ClientSecret:             oauthConf.ClientSecret,
		AuthURL:                  oauthConf.Endpoint.AuthURL,
		TokenURL:                 oauthConf.Endpoint.TokenURL,
		AuthStyle:                oauthConf.Endpoint.AuthStyle,
		RedirectURL:              oauthConf.RedirectURL,
		Scopes:                   strings.Join(oauthConf.Scopes, " "),
		StaticOAuthTest:          true,
		StaticOAuthTestStatus:    apitypes.MCPStaticOAuthTestStatusPending,
	}
	if err := c.encryptMCPOAuthPendingState(ctx, ps); err != nil {
		return MCPStaticOAuthTestStart{}, fmt.Errorf("failed to encrypt static OAuth test: %w", err)
	}
	if err := c.db.WithContext(ctx).Create(ps).Error; err != nil {
		return MCPStaticOAuthTestStart{}, err
	}
	return start, nil
}

func (c *Client) GetMCPStaticOAuthTestStatus(ctx context.Context, testState, userID, mcpID string) (apitypes.MCPStaticOAuthTestResult, error) {
	var ps types.MCPOAuthPendingState
	if err := c.db.WithContext(ctx).Where("static_o_auth_test_state_hash = ?", hashMCPStaticOAuthValue(testState)).First(&ps).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return apitypes.MCPStaticOAuthTestResult{}, ErrMCPStaticOAuthTestInvalid
		}
		return apitypes.MCPStaticOAuthTestResult{}, err
	}
	if err := c.decryptMCPOAuthPendingState(ctx, &ps); err != nil {
		return apitypes.MCPStaticOAuthTestResult{}, fmt.Errorf("failed to decrypt static OAuth test: %w", err)
	}
	if !ps.StaticOAuthTest || !secureStringEqual(ps.UserID, userID) || !secureStringEqual(ps.MCPID, mcpID) {
		return apitypes.MCPStaticOAuthTestResult{}, ErrMCPStaticOAuthTestInvalid
	}
	expiresAt := ps.CreatedAt.Add(pendingStateTTL)
	if time.Since(ps.CreatedAt) >= pendingStateTTL {
		return apitypes.MCPStaticOAuthTestResult{Status: apitypes.MCPStaticOAuthTestStatusFailed, FailureCategory: apitypes.MCPStaticOAuthTestFailureExpired, ExpiresAt: apitypes.Time{Time: expiresAt}}, nil
	}
	status := ps.StaticOAuthTestStatus
	failureCategory := ps.StaticOAuthTestFailureCategory
	if status == mcpStaticOAuthTestStatusClaimed {
		// A missing claim time belongs to a row claimed before this column existed, so
		// the attempt is abandoned rather than in flight.
		if claimedAt := ps.StaticOAuthTestClaimedAt; claimedAt != nil && time.Since(*claimedAt) < staticOAuthTestClaimLease {
			status = apitypes.MCPStaticOAuthTestStatusPending
		} else {
			status = apitypes.MCPStaticOAuthTestStatusFailed
			failureCategory = apitypes.MCPStaticOAuthTestFailureInterrupted
		}
	}
	return apitypes.MCPStaticOAuthTestResult{Status: status, FailureCategory: failureCategory, Proof: ps.StaticOAuthSaveProof, ExpiresAt: apitypes.Time{Time: expiresAt}}, nil
}

func (c *Client) ClaimMCPStaticOAuthTest(ctx context.Context, state string) (*types.MCPOAuthPendingState, error) {
	result := c.db.WithContext(ctx).Model(&types.MCPOAuthPendingState{}).
		Where("hashed_state = ? AND static_o_auth_test = ? AND static_o_auth_test_status = ? AND created_at >= ?", hashMCPStaticOAuthValue(state), true, apitypes.MCPStaticOAuthTestStatusPending, time.Now().Add(-pendingStateTTL)).
		Updates(map[string]any{
			"static_o_auth_test_status":     mcpStaticOAuthTestStatusClaimed,
			"static_o_auth_test_claimed_at": time.Now(),
		})
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		return nil, ErrMCPStaticOAuthTestInvalid
	}
	return c.GetMCPOAuthPendingState(ctx, state)
}

func (c *Client) CompleteMCPStaticOAuthTest(ctx context.Context, state string, status apitypes.MCPStaticOAuthTestStatus, failure apitypes.MCPStaticOAuthTestFailureCategory) error {
	if !validMCPStaticOAuthTestCompletion(status, failure) {
		return ErrMCPStaticOAuthTestInvalid
	}
	completedAt := time.Now()
	return c.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var pending types.MCPOAuthPendingState
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("hashed_state = ? AND static_o_auth_test = ? AND static_o_auth_test_status IN ? AND created_at >= ?", hashMCPStaticOAuthValue(state), true, []apitypes.MCPStaticOAuthTestStatus{apitypes.MCPStaticOAuthTestStatusPending, mcpStaticOAuthTestStatusClaimed}, completedAt.Add(-pendingStateTTL)).
			// A claim whose lease lapsed has already been reported as interrupted; a very
			// late callback must not resurrect it.
			Where("(static_o_auth_test_status <> ? OR static_o_auth_test_claimed_at > ?)", mcpStaticOAuthTestStatusClaimed, completedAt.Add(-staticOAuthTestClaimLease)).
			First(&pending).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrMCPStaticOAuthTestInvalid
			}
			return err
		}
		updates := map[string]any{
			"static_o_auth_test_status": status, "static_o_auth_test_failure_category": failure,
			"static_o_auth_test_completed_at": completedAt, "static_o_auth_save_proof": "", "static_o_auth_save_proof_hash": "",
		}
		if status == apitypes.MCPStaticOAuthTestStatusSucceeded {
			proof := strings.ToLower(rand.Text())
			encryptedProof, err := c.encryptMCPStaticOAuthSaveProof(ctx, &pending, proof)
			if err != nil {
				return fmt.Errorf("failed to encrypt static OAuth save proof: %w", err)
			}
			updates["static_o_auth_save_proof"] = encryptedProof
			updates["static_o_auth_save_proof_hash"] = hashMCPStaticOAuthValue(proof)
		}
		return tx.Model(&pending).Updates(updates).Error
	})
}

func validMCPStaticOAuthTestCompletion(status apitypes.MCPStaticOAuthTestStatus, failure apitypes.MCPStaticOAuthTestFailureCategory) bool {
	if status == apitypes.MCPStaticOAuthTestStatusSucceeded {
		return failure == ""
	}
	if status != apitypes.MCPStaticOAuthTestStatusFailed {
		return false
	}
	switch failure {
	case apitypes.MCPStaticOAuthTestFailureAuthorizationDenied, apitypes.MCPStaticOAuthTestFailureInvalidCallback, apitypes.MCPStaticOAuthTestFailureTokenExchange:
		return true
	default:
		return false
	}
}

func (c *Client) ClaimMCPStaticOAuthCredentialProof(ctx context.Context, proofValue, userID, mcpID, mcpURL, clientID, clientSecret string) (*MCPStaticOAuthCredentialClaim, error) {
	var rejected error
	err := c.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var proof types.MCPOAuthPendingState
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("static_o_auth_save_proof_hash = ?", hashMCPStaticOAuthValue(proofValue)).First(&proof).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrMCPStaticOAuthTestInvalid
			}
			return err
		}
		if err := c.decryptMCPOAuthPendingState(ctx, &proof); err != nil {
			return fmt.Errorf("failed to decrypt static OAuth test: %w", err)
		}
		if err := tx.Delete(&proof).Error; err != nil {
			return err
		}
		if !proof.StaticOAuthTest || proof.StaticOAuthTestStatus != apitypes.MCPStaticOAuthTestStatusSucceeded || time.Since(proof.CreatedAt) >= pendingStateTTL ||
			!secureStringEqual(proof.UserID, userID) || !secureStringEqual(proof.MCPID, mcpID) || !secureStringEqual(proof.URL, mcpURL) ||
			!secureStringEqual(proof.ClientID, clientID) || !secureStringEqual(proof.ClientSecret, clientSecret) || !secureStringEqual(proof.StaticOAuthSaveProof, proofValue) {
			rejected = ErrMCPStaticOAuthTestInvalid
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if rejected != nil {
		return nil, rejected
	}
	return &MCPStaticOAuthCredentialClaim{mcpID: mcpID, mcpURL: mcpURL, clientID: clientID, clientSecret: clientSecret, generation: hashMCPStaticOAuthValue(proofValue)}, nil
}

// CommitClaimedMCPStaticOAuthCredential stores the claimed application. A replacement
// revokes only the grants the previous application issued; reconcileMCPIDs are
// notified after commit but never broaden the deletion, so a user's own dynamic
// grant on the same deployment survives.
func (c *Client) CommitClaimedMCPStaticOAuthCredential(ctx context.Context, claim *MCPStaticOAuthCredentialClaim, replace bool, reconcileMCPIDs ...string) error {
	if claim == nil {
		return ErrMCPStaticOAuthTestInvalid
	}
	if c.encryptionConfig == nil || c.encryptionConfig.Transformers[credentialGroupResource] == nil {
		return ErrMCPStaticOAuthEncryptionRequired
	}
	credential := types.Credential{Context: system.MCPOAuthCredentialName(claim.mcpID), Name: system.StaticOAuthCredentialName, Secrets: map[string]string{
		"CLIENT_ID": claim.clientID, "CLIENT_SECRET": claim.clientSecret, "MCP_URL": claim.mcpURL, "GENERATION": claim.generation,
	}}
	if err := c.encryptCredential(ctx, &credential); err != nil {
		return fmt.Errorf("failed to encrypt credential: %w", err)
	}
	var changed []string
	err := c.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if replace {
			var existing types.Credential
			if err := tx.Where("context = ? AND name = ?", credential.Context, credential.Name).First(&existing).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return ErrMCPStaticOAuthCredentialNotFound
				}
				return err
			}
			// Refuse to overwrite an application this server cannot read: an
			// undecryptable row means a lost or rotated key, and replacing it would
			// also revoke grants the operator has no way to inspect first.
			if err := c.decryptCredential(ctx, &existing); err != nil {
				return fmt.Errorf("failed to decrypt existing static OAuth credential: %w", err)
			}
		}
		conflict := clause.OnConflict{Columns: []clause.Column{{Name: "context"}, {Name: "name"}}, DoUpdates: clause.AssignmentColumns([]string{"secrets", "encrypted"})}
		if !replace {
			conflict.DoNothing, conflict.DoUpdates = true, nil
		}
		result := tx.Clauses(conflict).Create(&credential)
		if result.Error != nil {
			return result.Error
		}
		if !replace && result.RowsAffected != 1 {
			return ErrMCPStaticOAuthCredentialExists
		}
		if replace {
			var err error
			changed, err = deleteOwnedMCPStaticOAuthTokens(tx, claim.mcpID, reconcileMCPIDs)
			if err != nil {
				return err
			}
		}
		return tx.Delete(&types.MCPOAuthPendingState{}, "mcp_id = ? AND static_o_auth_test = ?", claim.mcpID, true).Error
	})
	if err != nil {
		return err
	}
	return c.triggerMCPOAuthTokenChanges(ctx, changed)
}

// DeleteMCPStaticOAuthCredential removes the shared application, every pending
// static OAuth test for the entry, and the grants that application issued, in
// one transaction. reconcileMCPIDs are notified after commit but never widen the
// deletion, so a user's own dynamic grant on the same deployment survives. It
// returns whether an application row existed. The caller must hold the entry's
// credential lock throughout.
func (c *Client) DeleteMCPStaticOAuthCredential(ctx context.Context, mcpID string, reconcileMCPIDs ...string) (bool, error) {
	return c.deleteMCPStaticOAuthCredential(ctx, mcpID, "", nil, reconcileMCPIDs)
}

// DeleteMCPStaticOAuthCredentialGeneration clears the application only when it is
// still the generation the caller reviewed, with the same ownership-scoped grant
// cleanup as a replacement.
func (c *Client) DeleteMCPStaticOAuthCredentialGeneration(ctx context.Context, mcpID, expectedGeneration string, reconcileMCPIDs ...string) (bool, error) {
	if expectedGeneration == "" {
		return false, ErrMCPOAuthCatalogCredentialChanged
	}
	return c.deleteMCPStaticOAuthCredential(ctx, mcpID, expectedGeneration, nil, reconcileMCPIDs)
}

// DeleteMCPStaticOAuthStateForDeletedCatalogEntry removes the entry's static
// OAuth state and, unlike DeleteMCPStaticOAuthCredential, every grant held on
// the entry's deployments whoever issued it, because those deployments are going
// away with the entry. Callers must use it only while deleting the catalog entry
// itself.
func (c *Client) DeleteMCPStaticOAuthStateForDeletedCatalogEntry(ctx context.Context, mcpID string, deploymentMCPIDs ...string) (bool, error) {
	return c.deleteMCPStaticOAuthCredential(ctx, mcpID, "", deploymentMCPIDs, deploymentMCPIDs)
}

// deleteMCPStaticOAuthCredential checks expectedGeneration only when it is set;
// purgeMCPIDs widens grant deletion beyond the entry-owned grants.
func (c *Client) deleteMCPStaticOAuthCredential(ctx context.Context, mcpID, expectedGeneration string, purgeMCPIDs, reconcileMCPIDs []string) (bool, error) {
	credentialContext := system.MCPOAuthCredentialName(mcpID)
	var deleted bool
	var changed []string
	err := c.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if expectedGeneration != "" {
			var current types.Credential
			err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("context = ? AND name = ?", credentialContext, system.StaticOAuthCredentialName).First(&current).Error
			if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
			if err == nil {
				if err := c.decryptCredential(ctx, &current); err != nil {
					return fmt.Errorf("failed to decrypt static OAuth credential: %w", err)
				}
				if !secureStringEqual(current.Secrets["GENERATION"], expectedGeneration) {
					return ErrMCPOAuthCatalogCredentialChanged
				}
			}
		}
		result := tx.Where("context = ? AND name = ?", credentialContext, system.StaticOAuthCredentialName).Delete(&types.Credential{})
		if result.Error != nil {
			return result.Error
		}
		deleted = result.RowsAffected > 0
		var err error
		if len(purgeMCPIDs) == 0 {
			changed, err = deleteOwnedMCPStaticOAuthTokens(tx, mcpID, reconcileMCPIDs)
		} else {
			changed, err = deleteMCPStaticOAuthTokensForDeletedCatalogEntry(tx, mcpID, purgeMCPIDs, reconcileMCPIDs)
		}
		if err != nil {
			return err
		}
		return tx.Where("mcp_id = ? AND static_o_auth_test = ?", mcpID, true).Delete(&types.MCPOAuthPendingState{}).Error
	})
	if err != nil {
		return false, err
	}
	return deleted, c.triggerMCPOAuthTokenChanges(ctx, changed)
}

func deleteOwnedMCPStaticOAuthTokens(tx *gorm.DB, catalogEntryName string, reconcileMCPIDs []string) ([]string, error) {
	return deleteMCPOAuthTokensInScope(tx.Model(&types.MCPOAuthToken{}).Where("catalog_entry_name = ?", catalogEntryName), reconcileMCPIDs)
}

func deleteMCPStaticOAuthTokensForDeletedCatalogEntry(tx *gorm.DB, catalogEntryName string, deploymentMCPIDs, reconcileMCPIDs []string) ([]string, error) {
	scope := tx.Model(&types.MCPOAuthToken{}).Where("catalog_entry_name = ? OR mcp_id IN ?", catalogEntryName, deploymentMCPIDs)
	return deleteMCPOAuthTokensInScope(scope, reconcileMCPIDs)
}

// deleteMCPOAuthTokensInScope returns every deployment that lost a grant plus
// reconcileMCPIDs, so a retry after a failed notification still reaches the
// deployments whose rows the first attempt already removed.
func deleteMCPOAuthTokensInScope(scope *gorm.DB, reconcileMCPIDs []string) ([]string, error) {
	var mcpIDs []string
	if err := scope.Session(&gorm.Session{}).Distinct("mcp_id").Pluck("mcp_id", &mcpIDs).Error; err != nil {
		return nil, err
	}
	if err := scope.Session(&gorm.Session{}).Delete(&types.MCPOAuthToken{}).Error; err != nil {
		return nil, err
	}
	return append(mcpIDs, reconcileMCPIDs...), nil
}

func (c *Client) triggerMCPOAuthTokenChanges(ctx context.Context, mcpIDs []string) error {
	var errs []error
	seen := map[string]struct{}{}
	for _, id := range mcpIDs {
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		if err := c.triggerMCPOAuthTokenChange(ctx, id); err != nil {
			// Name the server so the operator can tell whose grant cleanup still
			// needs a retry; the rows are already gone and nothing else records it.
			errs = append(errs, fmt.Errorf("failed to trigger OAuth token change for %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

func (c *Client) CommitMCPOAuthPendingStateToken(ctx context.Context, pending *types.MCPOAuthPendingState, oauthAuthRequestID string, oauthConf *oauth2.Config, token *oauth2.Token) error {
	entryName := pending.CatalogEntryName
	if entryName == "" && c.storageClient != nil {
		// A row written before entry identity was persisted carries no entry name;
		// recover it from the server so the static-OAuth-only check below still
		// applies. This needs no existing grant, so a first-time dynamic
		// authorization started before the upgrade still completes.
		recovered, err := c.mcpCatalogEntryName(ctx, pending.MCPID)
		if err != nil {
			c.deleteChangedMCPOAuthPendingState(ctx, pending.HashedState, ErrMCPOAuthCatalogCredentialChanged)
			return ErrMCPOAuthCatalogCredentialChanged
		}
		entryName = recovered
	}
	if entryName != "" && pending.CatalogCredentialGeneration == "" {
		// The pending state was started as a dynamic grant. If the entry has since
		// been made static-OAuth-only, committing it would store an untagged grant
		// that no credential change can revoke.
		if err := c.replaceDynamicCatalogOAuthToken(ctx, pending, entryName, oauthAuthRequestID, oauthConf, token); err != nil {
			c.deleteChangedMCPOAuthPendingState(ctx, pending.HashedState, err)
			return err
		}
		_ = c.DeleteMCPOAuthPendingState(ctx, pending.HashedState)
		return nil
	}
	if err := c.ReplaceMCPOAuthTokenWithCatalogCredentialGenerationFence(ctx, pending.UserID, pending.MCPID, pending.URL, pending.TunnelName, oauthAuthRequestID, entryName, pending.CatalogCredentialGeneration, oauthConf, token, pending.UpstreamChallenge); err != nil {
		c.deleteChangedMCPOAuthPendingState(ctx, pending.HashedState, err)
		return err
	}
	_ = c.DeleteMCPOAuthPendingState(ctx, pending.HashedState)
	return nil
}

// replaceDynamicCatalogOAuthToken stores a dynamic grant for a catalog-backed MCP.
// The static-OAuth-only check and the write share the catalog mutation lock, so an
// entry cannot be made static-only between them; a static-only entry accepts only
// grants fenced to its current credential generation.
func (c *Client) replaceDynamicCatalogOAuthToken(ctx context.Context, pending *types.MCPOAuthPendingState, entryName, oauthAuthRequestID string, oauthConf *oauth2.Config, token *oauth2.Token) error {
	if c.storageClient == nil {
		return fmt.Errorf("storage client is unavailable")
	}
	releaseCatalog, err := c.AcquireCredentialLock(ctx, system.MCPStaticOAuthCatalogMutationLock)
	if err != nil {
		return fmt.Errorf("failed to coordinate dynamic catalog OAuth token write with catalog mutation: %w", err)
	}
	defer releaseCatalog()
	releaseCredential, err := c.AcquireCredentialLock(ctx, system.MCPOAuthCredentialName(entryName))
	if err != nil {
		return fmt.Errorf("failed to coordinate dynamic catalog OAuth token write: %w", err)
	}
	defer releaseCredential()
	entry, err := c.mcpCatalogEntry(ctx, entryName)
	if err != nil || (entry.Spec.Manifest.RemoteConfig != nil && entry.Spec.Manifest.RemoteConfig.StaticOAuthRequired) {
		return ErrMCPOAuthCatalogCredentialChanged
	}
	return c.ReplaceMCPOAuthToken(ctx, pending.UserID, pending.MCPID, pending.URL, pending.TunnelName, oauthAuthRequestID, oauthConf, token, pending.UpstreamChallenge)
}

func (c *Client) deleteChangedMCPOAuthPendingState(ctx context.Context, hashedState string, err error) {
	if errors.Is(err, ErrMCPOAuthCatalogCredentialChanged) {
		_ = c.DeleteMCPOAuthPendingState(ctx, hashedState)
	}
}

// CreateMCPOAuthPendingState keeps upstream's argument order (tunnelName before
// oauthAuthRequestID) and records no catalog entry. A caller that needs the
// catalog credential-generation fence uses CreateMCPOAuthPendingStateWithTunnel:
// both take the same number of strings, so a fork-order call here would compile
// and silently bind the auth request as the tunnel.
func (c *Client) CreateMCPOAuthPendingState(ctx context.Context, userID, initiatorUserID, mcpID, mcpURL, tunnelName, oauthAuthRequestID, state, verifier, resourceURL string, oauthConf *oauth2.Config, upstreamChallenge ...string) error {
	return c.CreateMCPOAuthPendingStateWithTunnel(ctx, userID, initiatorUserID, mcpID, mcpURL, tunnelName, oauthAuthRequestID, "", state, verifier, resourceURL, oauthConf, upstreamChallenge...)
}

func (c *Client) CreateMCPOAuthPendingStateWithTunnel(ctx context.Context, userID, initiatorUserID, mcpID, mcpURL, tunnelName, oauthAuthRequestID, catalogEntryName, state, verifier, resourceURL string, oauthConf *oauth2.Config, upstreamChallenge ...string) error {
	generation := ""
	staticOAuth := false
	if catalogEntryName != "" {
		entry, err := c.mcpCatalogEntry(ctx, catalogEntryName)
		if err != nil {
			return err
		}
		staticOAuth = entry.Spec.Manifest.RemoteConfig != nil && entry.Spec.Manifest.RemoteConfig.StaticOAuthRequired
	}
	if staticOAuth {
		releaseCatalog, err := c.AcquireCredentialLock(ctx, system.MCPStaticOAuthCatalogMutationLock)
		if err != nil {
			return err
		}
		defer releaseCatalog()
		releaseCredential, err := c.AcquireCredentialLock(ctx, system.MCPOAuthCredentialName(catalogEntryName))
		if err != nil {
			return err
		}
		defer releaseCredential()
		credential, err := c.RevealCredential(ctx, []string{system.MCPOAuthCredentialName(catalogEntryName)}, system.StaticOAuthCredentialName)
		if err != nil || !secureStringEqual(credential.Secrets["CLIENT_ID"], oauthConf.ClientID) || !secureStringEqual(credential.Secrets["CLIENT_SECRET"], oauthConf.ClientSecret) || !secureStringEqual(credential.Secrets["MCP_URL"], mcpURL) {
			return ErrMCPOAuthCatalogCredentialChanged
		}
		generation = credential.Secrets["GENERATION"]
		if generation == "" {
			return ErrMCPOAuthCatalogCredentialChanged
		}
	}
	hashedState := fmt.Sprintf("%x", sha256.Sum256([]byte(state)))
	ps := &types.MCPOAuthPendingState{
		HashedState:                 hashedState,
		State:                       state,
		Verifier:                    verifier,
		UserID:                      userID,
		InitiatorUserID:             initiatorUserID,
		MCPID:                       mcpID,
		URL:                         mcpURL,
		ResourceURL:                 resourceURL,
		TunnelName:                  tunnelName,
		CatalogEntryName:            catalogEntryName,
		CatalogCredentialGeneration: generation,
		OAuthAuthRequestID:          oauthAuthRequestID,
		ClientID:                    oauthConf.ClientID,
		ClientSecret:                oauthConf.ClientSecret,
		AuthURL:                     oauthConf.Endpoint.AuthURL,
		TokenURL:                    oauthConf.Endpoint.TokenURL,
		AuthStyle:                   oauthConf.Endpoint.AuthStyle,
		RedirectURL:                 oauthConf.RedirectURL,
		Scopes:                      strings.Join(oauthConf.Scopes, " "),
	}

	if len(upstreamChallenge) > 0 {
		ps.UpstreamChallenge = upstreamChallenge[0]
	}

	if err := c.encryptMCPOAuthPendingState(ctx, ps); err != nil {
		return fmt.Errorf("failed to encrypt pending state: %w", err)
	}

	return c.db.WithContext(ctx).Create(ps).Error
}

func (c *Client) GetMCPOAuthPendingState(ctx context.Context, state string) (*types.MCPOAuthPendingState, error) {
	hashedState := fmt.Sprintf("%x", sha256.Sum256([]byte(state)))
	ps := new(types.MCPOAuthPendingState)
	if err := c.db.WithContext(ctx).Where("hashed_state = ?", hashedState).First(ps).Error; err != nil {
		return nil, err
	}

	if err := c.decryptMCPOAuthPendingState(ctx, ps); err != nil {
		return nil, fmt.Errorf("failed to decrypt pending state: %w", err)
	}

	return ps, nil
}

// ClaimMCPOAuthPendingState atomically marks an unclaimed, unexpired callback
// state as claimed and returns it, so its authorization code is exchanged at most
// once. The TTL is part of the claim predicate rather than left to background
// cleanup, which may not have run yet. Static OAuth credential tests have their
// own claim (ClaimMCPStaticOAuthTest) and are never matched here.
func (c *Client) ClaimMCPOAuthPendingState(ctx context.Context, state string) (*types.MCPOAuthPendingState, error) {
	hashedState := fmt.Sprintf("%x", sha256.Sum256([]byte(state)))
	now := time.Now()
	result := c.db.WithContext(ctx).Model(&types.MCPOAuthPendingState{}).
		Where("hashed_state = ? AND static_o_auth_test = ? AND claimed_at IS NULL AND created_at >= ?", hashedState, false, now.Add(-pendingStateTTL)).
		Update("claimed_at", now)
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		return nil, ErrMCPOAuthPendingStateInvalid
	}
	return c.GetMCPOAuthPendingState(ctx, state)
}

// ConsumeMCPOAuthPendingState elects one callback across replicas before code exchange.
// Decrypt first so a storage/decryption failure leaves the attempt available to its owner.
func (c *Client) ConsumeMCPOAuthPendingState(ctx context.Context, state string) (*types.MCPOAuthPendingState, error) {
	pending, err := c.GetMCPOAuthPendingState(ctx, state)
	if err != nil {
		return nil, err
	}

	// Static OAuth credential tests and already-claimed states are owned by their
	// own claim paths and must never be consumed by an ordinary callback.
	result := c.db.WithContext(ctx).Delete(&types.MCPOAuthPendingState{}, "hashed_state = ? AND static_o_auth_test = ? AND claimed_at IS NULL", pending.HashedState, false)
	if result.Error != nil {
		return nil, result.Error
	}

	if result.RowsAffected != 1 {
		return nil, gorm.ErrRecordNotFound
	}

	return pending, nil
}

// FindMCPOAuthPendingState retrieves the same live attempt after a transaction URL save failed.
func (c *Client) FindMCPOAuthPendingState(ctx context.Context, userID, mcpID, mcpURL, requestID, challenge string) (*types.MCPOAuthPendingState, error) {
	pending := new(types.MCPOAuthPendingState)
	binding := &types.MCPOAuthPendingState{
		UserID:             userID,
		MCPID:              mcpID,
		URL:                mcpURL,
		OAuthAuthRequestID: requestID,
		UpstreamChallenge:  challenge,
	}
	if err := c.db.WithContext(ctx).
		Where(binding, "UserID", "MCPID", "URL", "OAuthAuthRequestID", "UpstreamChallenge").
		// A claimed callback state is spent even while its row awaits commit, so it
		// must never be offered again as a live attempt.
		Where("created_at > ? AND claimed_at IS NULL AND static_o_auth_test = ?", time.Now().Add(-pendingStateTTL), false).
		First(pending).Error; err != nil {
		return nil, err
	}

	if err := c.decryptMCPOAuthPendingState(ctx, pending); err != nil {
		return nil, fmt.Errorf("failed to decrypt pending state: %w", err)
	}

	return pending, nil
}

func (c *Client) DeleteMCPOAuthPendingState(ctx context.Context, hashedState string) error {
	return c.db.WithContext(ctx).Delete(&types.MCPOAuthPendingState{}, "hashed_state = ?", hashedState).Error
}

func (c *Client) CleanupExpiredMCPOAuthPendingStates(ctx context.Context, olderThan time.Duration) error {
	cutoff := time.Now().Add(-olderThan)
	if err := c.db.WithContext(ctx).Delete(&types.MCPOAuthChallenge{}, "expires_at < ?", time.Now()).Error; err != nil {
		return err
	}

	if err := c.db.WithContext(ctx).Delete(&types.MCPOAuthAttemptBudget{}, "expires_at < ?", time.Now()).Error; err != nil {
		return err
	}

	return c.db.WithContext(ctx).Delete(&types.MCPOAuthPendingState{}, "created_at < ?", cutoff).Error
}

func (c *Client) runPendingStateCleanup(ctx context.Context) {
	timer := time.NewTimer(pendingStateTTL)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		if err := c.CleanupExpiredMCPOAuthPendingStates(ctx, pendingStateTTL); err != nil {
			slog.Error("Failed to cleanup expired MCP OAuth pending states", "error", err)
		}

		timer.Reset(pendingStateTTL)
	}
}

// Encryption for MCPOAuthToken

func (c *Client) encryptMCPOAuthToken(ctx context.Context, token *types.MCPOAuthToken) error {
	if c.encryptionConfig == nil {
		return nil
	}

	transformer := c.encryptionConfig.Transformers[mcpOAuthTokenGroupResource]
	if transformer == nil {
		return nil
	}

	var (
		b    []byte
		err  error
		errs []error

		dataCtx = mcpOAuthTokenCtx(token)
	)
	if b, err = transformer.TransformToStorage(ctx, []byte(token.AccessToken), dataCtx); err != nil {
		errs = append(errs, err)
	} else {
		token.AccessToken = base64.StdEncoding.EncodeToString(b)
	}
	if b, err = transformer.TransformToStorage(ctx, []byte(token.RefreshToken), dataCtx); err != nil {
		errs = append(errs, err)
	} else {
		token.RefreshToken = base64.StdEncoding.EncodeToString(b)
	}
	if b, err = transformer.TransformToStorage(ctx, []byte(token.ClientID), dataCtx); err != nil {
		errs = append(errs, err)
	} else {
		token.ClientID = base64.StdEncoding.EncodeToString(b)
	}
	if b, err = transformer.TransformToStorage(ctx, []byte(token.ClientSecret), dataCtx); err != nil {
		errs = append(errs, err)
	} else {
		token.ClientSecret = base64.StdEncoding.EncodeToString(b)
	}

	token.Encrypted = true

	return errors.Join(errs...)
}

func (c *Client) decryptMCPOAuthToken(ctx context.Context, token *types.MCPOAuthToken) error {
	if !token.Encrypted || c.encryptionConfig == nil {
		return nil
	}

	transformer := c.encryptionConfig.Transformers[mcpOAuthTokenGroupResource]
	if transformer == nil {
		return nil
	}

	var (
		out, decoded []byte
		n            int
		err          error
		errs         []error

		dataCtx = mcpOAuthTokenCtx(token)
	)

	decoded = make([]byte, base64.StdEncoding.DecodedLen(len(token.AccessToken)))
	n, err = base64.StdEncoding.Decode(decoded, []byte(token.AccessToken))
	if err == nil {
		if out, _, err = transformer.TransformFromStorage(ctx, decoded[:n], dataCtx); err != nil {
			errs = append(errs, err)
		} else {
			token.AccessToken = string(out)
		}
	} else {
		errs = append(errs, err)
	}

	decoded = make([]byte, base64.StdEncoding.DecodedLen(len(token.RefreshToken)))
	n, err = base64.StdEncoding.Decode(decoded, []byte(token.RefreshToken))
	if err == nil {
		if out, _, err = transformer.TransformFromStorage(ctx, decoded[:n], dataCtx); err != nil {
			errs = append(errs, err)
		} else {
			token.RefreshToken = string(out)
		}
	} else {
		errs = append(errs, err)
	}

	decoded = make([]byte, base64.StdEncoding.DecodedLen(len(token.ClientID)))
	n, err = base64.StdEncoding.Decode(decoded, []byte(token.ClientID))
	if err == nil {
		if out, _, err = transformer.TransformFromStorage(ctx, decoded[:n], dataCtx); err != nil {
			errs = append(errs, err)
		} else {
			token.ClientID = string(out)
		}
	} else {
		errs = append(errs, err)
	}

	decoded = make([]byte, base64.StdEncoding.DecodedLen(len(token.ClientSecret)))
	n, err = base64.StdEncoding.Decode(decoded, []byte(token.ClientSecret))
	if err == nil {
		if out, _, err = transformer.TransformFromStorage(ctx, decoded[:n], dataCtx); err != nil {
			errs = append(errs, err)
		} else {
			token.ClientSecret = string(out)
		}
	} else {
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

func mcpOAuthTokenCtx(token *types.MCPOAuthToken) value.Context {
	return value.DefaultContext(fmt.Sprintf("%s/%s", mcpOAuthTokenGroupResource.String(), token.MCPID))
}

// Encryption for MCPOAuthPendingState

func (c *Client) encryptMCPOAuthPendingState(ctx context.Context, ps *types.MCPOAuthPendingState) error {
	if c.encryptionConfig == nil {
		if ps.StaticOAuthTest {
			return ErrMCPStaticOAuthEncryptionRequired
		}
		return nil
	}

	transformer := c.encryptionConfig.Transformers[mcpOAuthPendingStateGroupResource]
	if transformer == nil {
		// Fall back to using the token transformer if no specific one is configured
		transformer = c.encryptionConfig.Transformers[mcpOAuthTokenGroupResource]
		if transformer == nil {
			if ps.StaticOAuthTest {
				return ErrMCPStaticOAuthEncryptionRequired
			}
			return nil
		}
	}

	var errs []error
	dataCtx := mcpOAuthPendingStateCtx(ps)
	for _, field := range mcpOAuthPendingStateEncryptedFields(ps) {
		b, err := transformer.TransformToStorage(ctx, []byte(*field), dataCtx)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		*field = base64.StdEncoding.EncodeToString(b)
	}

	ps.Encrypted = true

	return errors.Join(errs...)
}

func (c *Client) decryptMCPOAuthPendingState(ctx context.Context, ps *types.MCPOAuthPendingState) error {
	if !ps.Encrypted {
		return nil
	}
	if c.encryptionConfig == nil {
		return ErrMCPStaticOAuthEncryptionRequired
	}

	transformer := c.encryptionConfig.Transformers[mcpOAuthPendingStateGroupResource]
	if transformer == nil {
		transformer = c.encryptionConfig.Transformers[mcpOAuthTokenGroupResource]
		if transformer == nil {
			return ErrMCPStaticOAuthEncryptionRequired
		}
	}

	var errs []error
	dataCtx := mcpOAuthPendingStateCtx(ps)
	for _, field := range mcpOAuthPendingStateEncryptedFields(ps) {
		decoded, err := base64.StdEncoding.DecodeString(*field)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out, _, err := transformer.TransformFromStorage(ctx, decoded, dataCtx)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		*field = string(out)
	}

	return errors.Join(errs...)
}

func (c *Client) encryptMCPStaticOAuthSaveProof(ctx context.Context, ps *types.MCPOAuthPendingState, proof string) (string, error) {
	if c.encryptionConfig == nil {
		return "", ErrMCPStaticOAuthEncryptionRequired
	}
	transformer := c.encryptionConfig.Transformers[mcpOAuthPendingStateGroupResource]
	if transformer == nil {
		transformer = c.encryptionConfig.Transformers[mcpOAuthTokenGroupResource]
	}
	if transformer == nil {
		return "", ErrMCPStaticOAuthEncryptionRequired
	}
	b, err := transformer.TransformToStorage(ctx, []byte(proof), mcpOAuthPendingStateCtx(ps))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func mcpOAuthPendingStateEncryptedFields(ps *types.MCPOAuthPendingState) []*string {
	fields := []*string{&ps.State, &ps.Verifier, &ps.ClientID, &ps.ClientSecret}
	if ps.StaticOAuthTest {
		fields = append(fields, &ps.URL, &ps.AuthURL, &ps.TokenURL, &ps.RedirectURL, &ps.Scopes)
		if ps.StaticOAuthSaveProof != "" {
			fields = append(fields, &ps.StaticOAuthSaveProof)
		}
	}
	return fields
}

func hashMCPStaticOAuthValue(input string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(input)))
}

func secureStringEqual(a, b string) bool {
	aHash := sha256.Sum256([]byte(a))
	bHash := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(aHash[:], bHash[:]) == 1
}

func mcpOAuthPendingStateCtx(ps *types.MCPOAuthPendingState) value.Context {
	return value.DefaultContext(fmt.Sprintf("%s/%s", mcpOAuthPendingStateGroupResource.String(), ps.MCPID))
}
