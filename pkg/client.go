// Package client is the main package for the PropelAuth Go library.
package client

import (
	"crypto/rsa"
	"fmt"
	"slices"
	"strconv"

	"encoding/json"
	"net/url"

	"github.com/google/uuid"

	"github.com/propelauth/propelauth-go/pkg/helpers"
	"github.com/propelauth/propelauth-go/pkg/models"
)

const backendURLApiOrigin = "https://propelauth-api.com"
const backendURLApiPrefix = backendURLApiOrigin + "/api/backend/v1/"

// ClientInterface contains all the methods for interacting with the PropelAuth backend and the JWT.
// It's also a convient listing of all the methods available to the integration programmer.
type ClientInterface interface {
	// user endpoints
	CreateAccessToken(userID uuid.UUID, durationInMinutes int, createAccessTokenOptions ...models.CreateAccessTokenOptions) (*models.AccessToken, error)
	CreateMagicLink(params models.CreateMagicLinkParams) (*models.CreateMagicLinkResponse, error)
	CreateUser(params models.CreateUserParams) (*models.UserID, error)
	DeleteUser(userID uuid.UUID) (bool, error)
	DisableUser(userID uuid.UUID) (bool, error)
	EnableUser(userID uuid.UUID) (bool, error)
	FetchBatchUserMetadataByEmails(emails []string, includeOrgs bool) (map[string]models.UserMetadata, error)
	FetchBatchUserMetadataByUserIds(userIds []uuid.UUID, includeOrgs bool) (map[uuid.UUID]models.UserMetadata, error)
	FetchBatchUserMetadataByUsernames(usernames []string, includeOrgs bool) (map[string]models.UserMetadata, error)
	FetchUserMetadataByEmail(email string, includeOrgs bool) (*models.UserMetadata, error)
	FetchUserMetadataByUserID(userID uuid.UUID, includeOrgs bool) (*models.UserMetadata, error)
	FetchUserMetadataByUsername(username string, includeOrgs bool) (*models.UserMetadata, error)
	FetchUsersByQuery(params models.UserQueryParams) (*models.UserList, error)
	MigrateUserFromExternalSource(params models.MigrateUserParams) (bool, error)
	MigrateUserPassword(params models.MigrateUserPasswordParams) (bool, error)
	UpdateUserEmail(userID uuid.UUID, params models.UpdateEmail) (bool, error)
	UpdateUserMetadata(userID uuid.UUID, params models.UpdateUserMetadata) (bool, error)
	UpdateUserPassword(userID uuid.UUID, params models.UpdateUserPasswordParam) (bool, error)
	EnableUserCanCreateOrgs(userID uuid.UUID) (bool, error)
	DisableUserCanCreateOrgs(userID uuid.UUID) (bool, error)
	ClearUserPassword(userID uuid.UUID) (bool, error)
	DisableUser2fa(userID uuid.UUID) (bool, error)
	ResendEmailConfirmation(userID uuid.UUID) (bool, error)
	LogoutAllUserSessions(userID uuid.UUID) (bool, error)
	FetchUserSignupQueryParameters(UserID uuid.UUID) (*models.UserSignupQueryParamsResponse, error)
	FetchEmployeeByID(employeeID uuid.UUID) (*models.FetchEmployeeByIDResponse, error)
	FetchUserOAuthTokens(userID uuid.UUID) (*models.SocialLoginTokensResponse, error)
	FetchFreshTokenFromProvider(userID uuid.UUID, provider models.SocialLoginTokenProvider) (*models.SocialLoginToken, error)

	// Step Up MFA
	VerifyStepUpGrant(params models.VerifyStepUpGrantRequest) (*models.StepUpMfaVerifyGrantResponse, error)
	VerifyStepUpTotpChallenge(params models.VerifyTotpChallengeRequest) (*models.StepUpMfaVerifyTotpResponse, error)
	FetchUserMfaMethods(UserID uuid.UUID) (*models.FetchUserMfaMethodsResponse, error)
	SendSmsMfaCode(params models.SendSmsMfaCodeRequest) (*models.SendSmsMfaCodeResponse, error)
	VerifySmsChallenge(params models.VerifySmsChallengeRequest) (*models.VerifySmsChallengeResponse, error)

	// org endpoints
	AllowOrgToSetupSamlConnection(orgID uuid.UUID) (bool, error)
	CreateOrg(name string) (*models.OrgMetadata, error)
	CreateOrgV2(params models.CreateOrgV2Params) (*models.CreateOrgV2Response, error)
	DeleteOrg(orgID uuid.UUID) (bool, error)
	DisallowOrgToSetupSamlConnection(orgID uuid.UUID) (bool, error)
	FetchOrg(orgID uuid.UUID) (*models.OrgCompleteMetadata, error)
	FetchOrgByQuery(params models.OrgQueryParams) (*models.OrgList, error)
	FetchCustomRoleMappings() (*models.CustomRoleMappingList, error)
	FetchPendingInvites(params models.FetchPendingInvitesParams) (*models.PendingInvitesPage, error)
	UpdateOrgMetadata(orgID uuid.UUID, params models.UpdateOrg) (bool, error)
	SubscribeOrgToRoleMapping(orgID uuid.UUID, params models.OrgRoleMappingSubscription) (bool, error)
	ChangeUserRoleInOrg(params models.ChangeUserRoleInOrg) (bool, error)
	RevokePendingOrgInvite(params models.RevokePendingOrgInvite) (bool, error)
	CreateOrgSamlConnectionLink(orgID uuid.UUID, params models.CreateSamlConnectionLinkBody) (*models.CreateSamlConnectionLinkResponse, error)
	FetchSamlSpMetadata(orgID uuid.UUID) (*models.SamlSpMetadata, error)
	SetSamlIdpMetadata(params models.SamlIdpMetadata) (bool, error)
	SamlGoLive(orgId uuid.UUID) (bool, error)
	DeleteSamlConnection(orgId uuid.UUID) (bool, error)
	SetOidcIdpMetadata(params models.SetOidcIdpMetadataRequest) (bool, error)

	// user in org endpoints
	AddUserToOrg(params models.AddUserToOrg) (bool, error)
	RemoveUserFromOrg(params models.RemoveUserFromOrg) (bool, error)
	InviteUserToOrg(params models.InviteUserToOrg) (bool, error)
	InviteUserToOrgByUserID(params models.InviteUserToOrgByUserID) (bool, error)
	FetchUsersInOrg(orgID uuid.UUID, params models.UserInOrgQueryParams) (*models.UserList, error)

	// api key endpoints
	FetchAPIKey(apiKeyID string) (*models.APIKeyFull, error)
	CreateAPIKey(params models.APIKeyCreateParams) (*models.APIKeyNew, error)
	UpdateAPIKey(apiKeyID string, params models.APIKeyUpdateParams) (bool, error)
	DeleteAPIKey(apiKeyID string) (bool, error)
	FetchCurrentAPIKeys(params models.APIKeysQueryParams) (*models.APIKeyResultPage, error)
	FetchArchivedAPIKeys(params models.APIKeysQueryParams) (*models.APIKeyResultPage, error)
	ValidatePersonalAPIKey(apiKeyToken string) (*models.PersonalAPIKeyValidation, error)
	ValidateOrgAPIKey(apiKeyToken string) (*models.OrgAPIKeyValidation, error)
	ValidateAPIKey(apiKeyToken string) (*models.APIKeyValidation, error)
	FetchAPIKeyUsage(params models.FetchAPIKeyUsageParams) (*models.APIKeyUsage, error)
	ImportAPIKey(params models.APIKeyImportParams) (*models.APIKeyImportedNew, error)
	ValidateImportedAPIKey(apiKeyToken string) (*models.APIKeyValidation, error)

	// scim endpoints
	FetchOrgScimGroups(params models.FetchOrgScimGroupsRequest) (*models.ScimGroupResultPage, error)
	FetchScimGroup(params models.FetchScimGroupRequest) (*models.ScimGroup, error)

	// user insights endpoints
	FetchUserTopInviterReport(reportInterval *string, pagination *models.ReportPagination) (*models.UserReport, error)
	FetchUserChampionReport(reportInterval *string, pagination *models.ReportPagination) (*models.UserReport, error)
	FetchUserChurnReport(reportInterval *string, pagination *models.ReportPagination) (*models.UserReport, error)
	FetchUserReengagementReport(reportInterval *string, pagination *models.ReportPagination) (*models.UserReport, error)
	FetchOrgGrowthReport(reportInterval *string, pagination *models.ReportPagination) (*models.OrgReport, error)
	FetchOrgAttritionReport(reportInterval *string, pagination *models.ReportPagination) (*models.OrgReport, error)
	FetchOrgChurnReport(reportInterval *string, pagination *models.ReportPagination) (*models.OrgReport, error)
	FetchOrgReengagementReport(reportInterval *string, pagination *models.ReportPagination) (*models.OrgReport, error)
	FetchChartMetricData(chartMetric string, cadence *string, chartRange *models.ChartRange) (*models.ChartData, error)

	// a method to validate the JWT
	GetUser(authHeader string) (*models.UserFromToken, error)
}

// Client is the main struct for the PropelAuth Go library. It contains all the methods for interacting with the
// PropelAuth backend.
type Client struct {
	integrationAPIKey         string
	authURL                   string
	tokenVerificationMetadata models.TokenVerificationMetadata
	queryHelper               helpers.QueryHelperInterface
	validationHelper          helpers.ValidationHelperInterface
}

// InitBaseAuth initializes the PropelAuth client with the authURL, integrationAPIKey.
//
// This is the normal entrance to accessing the PropelAuth backend.
//
// The authURL and integrationAPIKey can be found in your PropelAuth dashboard, in the "Backend Integrations" section.
// You can pass in a tokenVerificationMetadata if you have it, but it's not required.
func InitBaseAuth(authURL string, integrationAPIKey string, tokenVerificationMetadataInput *models.TokenVerificationMetadataInput) (ClientInterface, error) {
	// validate the authURL
	parsedAuthUrl, err := url.ParseRequestURI(authURL)
	if err != nil {
		return nil, fmt.Errorf("Couldn't parse the authURL: %w", err)
	} else if parsedAuthUrl.Scheme != "https" {
		return nil, fmt.Errorf("URL must start with https://")
	} else if parsedAuthUrl.Path != "" {
		return nil, fmt.Errorf("URL must not end with a trailing slash")
	} else if parsedAuthUrl.Host == "" {
		return nil, fmt.Errorf("Invalid URL")
	}

	// setup helpers
	queryHelper := helpers.NewQueryHelper(parsedAuthUrl.Host, backendURLApiPrefix)
	validationHelper := &helpers.ValidationHelper{}

	var tokenVerificationMetadata *models.TokenVerificationMetadata

	// if tokenVerificationMetadata wasn't passed in, create one
	if tokenVerificationMetadataInput == nil {
		endpointURL := backendURLApiOrigin + "/api/v1/token_verification_metadata"

		queryResponse, err := queryHelper.RequestHelper("GET", integrationAPIKey, endpointURL, nil)
		if err != nil {
			return nil, fmt.Errorf("Error on fetching token verification metadata: %w", err)
		}

		if queryResponse.StatusCode != 200 {
			switch statusCode := queryResponse.StatusCode; statusCode {
			case 401:
				return nil, fmt.Errorf("integrationAPIKey is incorrect")
			case 400:
				return nil, fmt.Errorf("Bad request: %s", queryResponse.BodyText)
			case 404:
				return nil, fmt.Errorf("URL is incorrect")
			case 429:
				return nil, fmt.Errorf("Rate limit exceeded")
			default:
				return nil, fmt.Errorf("Unknown error when fetching token verification metadata. Status code: %s. Body: %s", strconv.Itoa(queryResponse.StatusCode), queryResponse.BodyText)
			}
		}

		authTokenVerificationMetadataResponse := &models.AuthTokenVerificationMetadataResponse{}
		if err := json.Unmarshal(queryResponse.BodyBytes, authTokenVerificationMetadataResponse); err != nil {
			return nil, fmt.Errorf("Error on unmarshalling bytes to AuthTokenVerificationMetadataResponse: %w", err)
		}

		rsaPublicKey, err := validationHelper.ConvertPEMStringToRSAPublicKey(authTokenVerificationMetadataResponse.VerifierKeyPem)
		if err != nil {
			return nil, fmt.Errorf("Error converting a PEM string to an RSA Public Key: %w", err)
		}

		tokenVerificationMetadata = &models.TokenVerificationMetadata{
			VerifierKey: *rsaPublicKey,
			Issuer:      authURL,
		}
	} else {
		rsaPublicKey, err := validationHelper.ConvertPEMStringToRSAPublicKey(tokenVerificationMetadataInput.VerifierKey)
		if err != nil {
			return nil, fmt.Errorf("Error converting a PEM string to an RSA Public Key: %w", err)
		}

		var fallbackRSAPublicKey *rsa.PublicKey

		if tokenVerificationMetadataInput.FallbackVerifierKey != nil {
			fallbackRSAPublicKey, err = validationHelper.ConvertPEMStringToRSAPublicKey(*tokenVerificationMetadataInput.FallbackVerifierKey)
			if err != nil {
				return nil, fmt.Errorf("Error converting a PEM string to an RSA Public Key: %w", err)
			}
		}

		tokenVerificationMetadata = &models.TokenVerificationMetadata{
			VerifierKey:         *rsaPublicKey,
			Issuer:              tokenVerificationMetadataInput.Issuer,
			FallbackVerifierKey: fallbackRSAPublicKey,
		}
	}

	client := &Client{
		integrationAPIKey:         integrationAPIKey,
		authURL:                   authURL,
		tokenVerificationMetadata: *tokenVerificationMetadata,
		queryHelper:               queryHelper,
		validationHelper:          validationHelper,
	}

	return client, nil
}

// Public methods to fetch a user or users

// FetchUserMetadataByUserID will fetch a single user by their user ID. If includeOrgs is true, we'll also
// fetch the organizations data for each organization the user is in.
func (o *Client) FetchUserMetadataByUserID(userID uuid.UUID, includeOrgs bool) (*models.UserMetadata, error) {
	urlPostfix := fmt.Sprintf("user/%s", userID)

	queryParams := url.Values{
		"include_orgs": {strconv.FormatBool(includeOrgs)},
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching user by id: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching user by id: %w", err)
	}

	user := &models.UserMetadata{}
	if err := json.Unmarshal(queryResponse.BodyBytes, user); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to UserMetadata: %w", err)
	}

	return user, nil
}

// FetchUserMetadataByEmail will fetch a single user by their email. If includeOrgs is true, we'll also
// fetch the organizations data for each organization the user is in.
func (o *Client) FetchUserMetadataByEmail(email string, includeOrgs bool) (*models.UserMetadata, error) {
	urlPostfix := "user/email"

	queryParams := url.Values{
		"email":        {email},
		"include_orgs": {strconv.FormatBool(includeOrgs)},
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching user by email: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching user by email: %w", err)
	}

	user := &models.UserMetadata{}
	if err := json.Unmarshal(queryResponse.BodyBytes, user); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to UserMetadata: %w", err)
	}

	return user, nil
}

// FetchUserMetadataByUsername will fetch a single user by their username. If includeOrgs is true, we'll also
// fetch the organizations data for each organization the user is in.
func (o *Client) FetchUserMetadataByUsername(username string, includeOrgs bool) (*models.UserMetadata, error) {
	urlPostfix := "user/username"

	queryParams := url.Values{
		"username":     {username},
		"include_orgs": {strconv.FormatBool(includeOrgs)},
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching user by username: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching user by username: %w", err)
	}

	user := &models.UserMetadata{}
	if err := json.Unmarshal(queryResponse.BodyBytes, user); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to UserMetadata: %w", err)
	}

	return user, nil
}

// FetchBatchUserMetadataByUserIds will fetch all the users with the listed IDS. If includeOrgs is true, we'll
// also fetch the organizations data for each organization the user is in.
func (o *Client) FetchBatchUserMetadataByUserIds(userIds []uuid.UUID, includeOrgs bool) (map[uuid.UUID]models.UserMetadata, error) {
	urlPostfix := "user/user_ids"

	// assemble the parameters

	queryParams := url.Values{
		"include_orgs": {strconv.FormatBool(includeOrgs)},
	}

	type UserIds struct {
		UserIds []uuid.UUID `json:"user_ids"`
	}

	bodyParams := UserIds{
		UserIds: userIds,
	}

	bodyJSON, err := json.Marshal(bodyParams)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	// make the request

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, queryParams, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching batch users by ids: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching batch users by ids: %w", err)
	}

	users := &[]models.UserMetadata{}
	if err := json.Unmarshal(queryResponse.BodyBytes, users); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to []UserMetadata: %w", err)
	}

	// assemble the return

	userMap := map[uuid.UUID]models.UserMetadata{}
	for _, user := range *users {
		userMap[user.UserID] = user
	}

	return userMap, nil
}

// FetchBatchUserMetadataByEmails will fetch all the users with the listed emails. If includeOrgs is true, we'll
// also fetch the organizations data for each organization the user is in.
func (o *Client) FetchBatchUserMetadataByEmails(emails []string, includeOrgs bool) (map[string]models.UserMetadata, error) {
	urlPostfix := "user/emails"

	// assemble the parameters

	queryParams := url.Values{
		"include_orgs": {strconv.FormatBool(includeOrgs)},
	}

	type UserEmails struct {
		Emails []string `json:"emails"`
	}

	bodyParams := UserEmails{
		Emails: emails,
	}

	bodyJSON, err := json.Marshal(bodyParams)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	// make the request

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, queryParams, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching batch users by emails: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching batch users by emails: %w", err)
	}

	users := &[]models.UserMetadata{}
	if err := json.Unmarshal(queryResponse.BodyBytes, users); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to []UserMetadata: %w", err)
	}

	// assemble the return

	userMap := map[string]models.UserMetadata{}
	for _, user := range *users {
		userMap[user.Email] = user
	}

	return userMap, nil
}

// FetchBatchUserMetadataByUsernames will fetch all the users with the listed usernames. If includeOrgs is true,
// we'll also fetch the organizations data for each organization the user is in.
func (o *Client) FetchBatchUserMetadataByUsernames(usernames []string, includeOrgs bool) (map[string]models.UserMetadata, error) {
	urlPostfix := "user/usernames"

	// assemble the parameters

	queryParams := url.Values{
		"include_orgs": {strconv.FormatBool(includeOrgs)},
	}

	type UserNames struct {
		Usernames []string `json:"usernames"`
	}

	bodyParams := UserNames{
		Usernames: usernames,
	}

	bodyJSON, err := json.Marshal(bodyParams)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	// make the request

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, queryParams, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching batch users by usernames: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching batch users by usernames: %w", err)
	}

	users := &[]models.UserMetadata{}
	if err := json.Unmarshal(queryResponse.BodyBytes, users); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to []UserMetadata: %w", err)
	}

	// assemble the return

	userMap := map[string]models.UserMetadata{}
	for _, user := range *users {
		userMap[*user.Username] = user
	}

	return userMap, nil
}

// FetchUsersByQuery will fetch a paged list of users.
func (o *Client) FetchUsersByQuery(params models.UserQueryParams) (*models.UserList, error) {
	urlPostfix := "user/query"

	queryParams := url.Values{}

	if params.PageNumber != nil {
		queryParams.Add("page_number", strconv.Itoa(*params.PageNumber))
	}
	if params.PageSize != nil {
		queryParams.Add("page_size", strconv.Itoa(*params.PageSize))
	}
	if params.OrderBy != nil {
		queryParams.Add("order_by", *params.OrderBy)
	}
	if params.EmailOrUsername != nil {
		queryParams.Add("email_or_username", *params.EmailOrUsername)
	}
	if params.IncludeOrgs != nil {
		queryParams.Add("include_orgs", strconv.FormatBool(*params.IncludeOrgs))
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching users by query: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching users by query: %w", err)
	}

	users := &models.UserList{}
	if err := json.Unmarshal(queryResponse.BodyBytes, users); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to UserList: %w", err)
	}

	return users, nil
}

// public methods to modify a user

// CreateUser will create a new user.
func (o *Client) CreateUser(params models.CreateUserParams) (*models.UserID, error) {
	urlPostfix := "user/"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on creating user: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on creating user: %w", err)
	}

	user := &models.UserID{}
	if err := json.Unmarshal(queryResponse.BodyBytes, user); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to UserID: %w", err)
	}

	return user, nil
}

// UpdateUserEmail will update a user's email address. if RequireEmailConfirmation is set to true, we'll send
// out an email to confirm the new email address.
func (o *Client) UpdateUserEmail(userID uuid.UUID, params models.UpdateEmail) (bool, error) {
	urlPostfix := fmt.Sprintf("user/%s/email", userID)

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Put(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on updating user email: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on updating user email: %w", err)
	}

	return true, nil
}

// ClearUserPassword will clear a user's password.
func (o *Client) ClearUserPassword(userID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("user/%s/clear_password", userID)

	queryResponse, err := o.queryHelper.Put(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on clearing user password: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on clearing user password: %w", err)
	}

	return true, nil
}

// UpdateUserMetadata will update properties on a user. All fields are optional, we'll only update the ones
// that are provided.
func (o *Client) UpdateUserMetadata(userID uuid.UUID, params models.UpdateUserMetadata) (bool, error) {
	urlPostfix := fmt.Sprintf("user/%s", userID)

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Put(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on updating user metadata: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on updating user metadata: %w", err)
	}

	return true, nil
}

// UpdateUserPassword will update a user's password. If the user is logged in, they will be logged out.
func (o *Client) UpdateUserPassword(userID uuid.UUID, params models.UpdateUserPasswordParam) (bool, error) {
	urlPostfix := fmt.Sprintf("user/%s/password", userID)

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Put(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on updating user password: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on updating user password: %w", err)
	}

	return true, nil
}

// MigrateUserFromExternalSource will migrate a user from another system.
func (o *Client) MigrateUserFromExternalSource(params models.MigrateUserParams) (bool, error) {
	urlPostfix := "migrate_user/"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on migrating user: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on migrating user: %w", err)
	}

	return true, nil
}

// MigrateUserPassword will migrate a user's password from another system.
func (o *Client) MigrateUserPassword(params models.MigrateUserPasswordParams) (bool, error) {
	urlPostfix := "migrate_user/password"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on migrating user password: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on migrating user password: %w", err)
	}

	return true, nil
}

// DeleteUser will delete a user, removing them from all organizations they are in. This is a permanent
// action and cannot be undone. If you're unsure if you want this, use DisableUser instead.
func (o *Client) DeleteUser(userID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("user/%s", userID)

	queryResponse, err := o.queryHelper.Delete(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on deleting user: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on deleting user: %w", err)
	}

	return true, nil
}

// DisableUser will disable a user, preventing them from logging in.
func (o *Client) DisableUser(userID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("user/%s/disable", userID)

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on disabling user: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on disabling user: %w", err)
	}

	return true, nil
}

// EnableUser will enable a user, meaning they will be allowed to logging in.
func (o *Client) EnableUser(userID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("user/%s/enable", userID)

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on enabling user: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on enabling user: %w", err)
	}

	return true, nil
}

// EnableUserCanCreateOrgs will let a user create orgs even when the global users_can_create_orgs is set to false.
func (o *Client) EnableUserCanCreateOrgs(userID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("user/%s/can_create_orgs/enable", userID)

	queryResponse, err := o.queryHelper.Put(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on enable user can create orgs: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on enable user can create orgs: %w", err)
	}

	return true, nil
}

// DisableUserCanCreateOrgs will prevent a user from creating orgs, unless the global users_can_create_orgs is set to true.
func (o *Client) DisableUserCanCreateOrgs(userID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("user/%s/can_create_orgs/disable", userID)

	queryResponse, err := o.queryHelper.Put(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on disable user can create orgs: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on disable user can create orgs: %w", err)
	}

	return true, nil
}

// DisableUser2fa will disable 2fa for a user.
func (o *Client) DisableUser2fa(userID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("user/%s/disable_2fa", userID)

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on disabling user 2fa: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on disabling user 2fa: %w", err)
	}

	return true, nil
}

// public methods for users in orgs

// FetchUsersInOrg will fetch a paged list of users in an organization.
func (o *Client) FetchUsersInOrg(orgID uuid.UUID, params models.UserInOrgQueryParams) (*models.UserList, error) {
	urlPostfix := fmt.Sprintf("user/org/%s", orgID)

	queryParams := url.Values{}

	if params.PageNumber != nil {
		queryParams.Add("page_number", strconv.Itoa(*params.PageNumber))
	}
	if params.PageSize != nil {
		queryParams.Add("page_size", strconv.Itoa(*params.PageSize))
	}
	if params.IncludeOrgs != nil {
		queryParams.Add("include_orgs", strconv.FormatBool(*params.IncludeOrgs))
	}
	if params.Role != nil {
		queryParams.Add("role", *params.Role)
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching users in org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching users in org: %w", err)
	}

	users := &models.UserList{}
	if err := json.Unmarshal(queryResponse.BodyBytes, users); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to UserList: %w", err)
	}

	return users, nil
}

// AddUserToOrg will add a user to an org with a role.
func (o *Client) AddUserToOrg(params models.AddUserToOrg) (bool, error) {
	urlPostfix := "org/add_user"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on adding user to org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on adding user to org: %w", err)
	}

	return true, nil
}

// RemoveUserFromOrg will remove the user from an org.
func (o *Client) RemoveUserFromOrg(params models.RemoveUserFromOrg) (bool, error) {
	urlPostfix := "org/remove_user"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on removing user from org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on removing user from org: %w", err)
	}

	return true, nil
}

// ChangeUserRole will change a user's role in an org.
func (o *Client) ChangeUserRoleInOrg(params models.ChangeUserRoleInOrg) (bool, error) {
	urlPostfix := "org/change_role"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on changing user role in org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on changing user role in org: %w", err)
	}

	return true, nil
}

// InviteUserToOrg will email a user and invite them to join an org. If they don't have an account
//
//	yet, they'll be asked to make one, and will be able to join the org right afterwards.
func (o *Client) InviteUserToOrg(params models.InviteUserToOrg) (bool, error) {
	urlPostfix := "invite_user"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on inviting user to org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on inviting user to org: %w", err)
	}

	return true, nil
}

func (o *Client) InviteUserToOrgByUserID(params models.InviteUserToOrgByUserID) (bool, error) {
	urlPostfix := "invite_user_by_id"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on inviting user to org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on inviting user to org: %w", err)
	}

	return true, nil
}

// ResendEmailConfirmation will resend the email confirmation email to a user.
func (o *Client) ResendEmailConfirmation(userID uuid.UUID) (bool, error) {
	urlPostfix := "resend_email_confirmation"

	type ResendEmailConfirmationParams struct {
		UserID uuid.UUID `json:"user_id"`
	}

	bodyParams := ResendEmailConfirmationParams{
		UserID: userID,
	}
	bodyJSON, err := json.Marshal(bodyParams)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on resending email confirmation to user: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on resending email confirmation to user: %w", err)
	}

	return true, nil
}

// LogoutAllUserSessions will log out all of a user's sessions.
func (o *Client) LogoutAllUserSessions(userID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("user/%s/logout_all_sessions", userID)

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on logging out all user sessions : %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on logging out all user sessions: %w", err)
	}

	return true, nil
}

// public methods for orgs

// FetchOrg will fetch an org's data.
func (o *Client) FetchOrg(orgID uuid.UUID) (*models.OrgCompleteMetadata, error) {
	urlPostfix := fmt.Sprintf("org/%s", orgID)

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, nil)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching org: %w", err)
	}

	org := &models.OrgCompleteMetadata{}
	if err := json.Unmarshal(queryResponse.BodyBytes, org); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to OrgCompleteMetadata: %w", err)
	}

	return org, nil
}

// FetchOrgByQuery will fetch a paged list of organizations.
func (o *Client) FetchOrgByQuery(params models.OrgQueryParams) (*models.OrgList, error) {
	urlPostfix := "org/query"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching orgs by query: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching orgs by query: %w", err)
	}

	orgs := &models.OrgList{}
	if err := json.Unmarshal(queryResponse.BodyBytes, orgs); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to OrgList: %w", err)
	}

	return orgs, nil
}

// FetchCustomRoleMappings will fetch all custom Role-to-Permissions mappings available.
func (o *Client) FetchCustomRoleMappings() (*models.CustomRoleMappingList, error) {
	urlPostfix := "custom_role_mappings"

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, nil)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching custom_role_mappings: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching custom_role_mappings: %w", err)
	}

	custom_role_mappings := &models.CustomRoleMappingList{}
	if err := json.Unmarshal(queryResponse.BodyBytes, custom_role_mappings); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to CustomRoleMappingList: %w", err)
	}

	return custom_role_mappings, nil
}

// FetchPendingInvites will fetch a paged list of pending invites.
func (o *Client) FetchPendingInvites(params models.FetchPendingInvitesParams) (*models.PendingInvitesPage, error) {
	urlPostfix := "pending_org_invites"

	queryParams := url.Values{}

	if params.PageNumber != nil {
		queryParams.Add("page_number", strconv.Itoa(*params.PageNumber))
	}
	if params.PageSize != nil {
		queryParams.Add("page_size", strconv.Itoa(*params.PageSize))
	}
	if params.OrgID != nil {
		queryParams.Add("org_id", params.OrgID.String())
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching pending invites: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching pending invites: %w", err)
	}

	pendingInvites := &models.PendingInvitesPage{}
	if err := json.Unmarshal(queryResponse.BodyBytes, pendingInvites); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to PendingInvitesPage: %w", err)
	}

	return pendingInvites, nil
}

func (o *Client) RevokePendingOrgInvite(params models.RevokePendingOrgInvite) (bool, error) {
	urlPostfix := "pending_org_invites"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Delete(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error deleting pending org invite: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error deleting pending org invite: %w", err)
	}

	return true, nil
}

// NOTE: THIS IS DEPRECATED.
// CreateOrg will an organization and return its data, which is mostly just the org's ID.
func (o *Client) CreateOrg(name string) (*models.OrgMetadata, error) {
	urlPostfix := "org/"

	// assemble the parameters

	type CreateOrg struct {
		Name string `json:"name"`
	}

	bodyParams := CreateOrg{
		Name: name,
	}

	bodyJSON, err := json.Marshal(bodyParams)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	// make the request

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on creating org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on creating org: %w", err)
	}

	org := &models.OrgMetadata{}
	if err := json.Unmarshal(queryResponse.BodyBytes, org); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to OrgMetadata: %w", err)
	}

	return org, nil
}

// CreateOrgV2 is the updated version of CreateOrg. It will create an organization and return its data.
func (o *Client) CreateOrgV2(params models.CreateOrgV2Params) (*models.CreateOrgV2Response, error) {
	urlPostfix := "org/"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on creating org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on creating org: %w", err)
	}

	org := &models.CreateOrgV2Response{}
	if err := json.Unmarshal(queryResponse.BodyBytes, org); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to CreateOrgV2Response: %w", err)
	}

	return org, nil
}

// DeleteOrg will delete an organization.
func (o *Client) DeleteOrg(orgID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("org/%s", orgID)

	queryResponse, err := o.queryHelper.Delete(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on deleting an org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on deleting an org: %w", err)
	}

	return true, nil
}

// UpdateOrgMetadata will update properties on an organization. All fields are optional, we'll only update the ones
// that are provided.
func (o *Client) UpdateOrgMetadata(orgID uuid.UUID, params models.UpdateOrg) (bool, error) {
	urlPostfix := fmt.Sprintf("org/%s", orgID)

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Put(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on updating org metadata: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on updating org metadata: %w", err)
	}

	return true, nil
}

// SubscribeOrgToRoleMapping will subscribe the organization to a role mapping.
func (o *Client) SubscribeOrgToRoleMapping(orgID uuid.UUID, params models.OrgRoleMappingSubscription) (bool, error) {
	urlPostfix := fmt.Sprintf("org/%s", orgID)

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Put(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on subscribing org to a role mapping: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on subscribing org to a role mapping: %w", err)
	}

	return true, nil
}

// AllowOrgToSetupSamlConnection will turn on an org's ability to setup a SAML connection.
func (o *Client) AllowOrgToSetupSamlConnection(orgID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("org/%s/allow_saml", orgID)

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on allowing org to setup SAML connection: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on allowing org to setup SAML connection: %w", err)
	}

	return true, nil
}

// DisallowOrgToSetupSamlConnection will turn off an org's ability to setup a SAML connection. This is the default.
func (o *Client) DisallowOrgToSetupSamlConnection(orgID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("org/%s/disallow_saml", orgID)

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on disallowing org to setup SAML connection: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on disallowing org to setup SAML connection: %w", err)
	}

	return true, nil
}

// CreateOrgSamlConnectionLink will create a SAML connection link for an org.
func (o *Client) CreateOrgSamlConnectionLink(orgID uuid.UUID, params models.CreateSamlConnectionLinkBody) (*models.CreateSamlConnectionLinkResponse, error) {
	urlPostfix := fmt.Sprintf("org/%s/create_saml_connection_link", orgID)

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on creating SAML connection link for org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on creating SAML connection link for org: %w", err)
	}

	newUrl := &models.CreateSamlConnectionLinkResponse{}
	if err := json.Unmarshal(queryResponse.BodyBytes, newUrl); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to CreateSamlConnectionLinkResponse: %w", err)
	}

	return newUrl, nil
}

// FetchSamlSpMetadata will fetch the Service Provider metadata needed to configure a SAML connection for an org.
func (o *Client) FetchSamlSpMetadata(orgID uuid.UUID) (*models.SamlSpMetadata, error) {
	urlPostfix := fmt.Sprintf("saml_sp_metadata/%s", orgID)

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, nil)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching SAML SP Metadata for org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching SAML SP Metadata for org: %w", err)
	}

	spMetadata := &models.SamlSpMetadata{}
	if err := json.Unmarshal(queryResponse.BodyBytes, spMetadata); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to FetchSamlSpMetadata: %w", err)
	}

	return spMetadata, nil
}

// SetSamlIdpMetadata will set the Identity Provider metadata needed to configure a SAML connection for an org.
func (o *Client) SetSamlIdpMetadata(params models.SamlIdpMetadata) (bool, error) {
	urlPostfix := "saml_idp_metadata"

	// check that provider is valid
	valid_providers := []string{"Google", "Rippling", "OneLogin", "JumpCloud", "Okta", "Azure", "Duo", "Generic"}
	is_valid_provider := false
	for _, provider := range valid_providers {
		if params.Provider == provider {
			is_valid_provider = true
		}
	}
	if !is_valid_provider {
		return false, fmt.Errorf("Error on setting SAML IDP Metadata for org: provider must be one of %v", valid_providers)
	}

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on setting SAML IDP Metadata for org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on setting SAML IDP Metadata for org: %w", err)
	}

	return true, nil
}

// SetOidcIdpMetadata will set the Identity Provider metadata needed to configure a OIDC connection for an org.
func (o *Client) SetOidcIdpMetadata(params models.SetOidcIdpMetadataRequest) (bool, error) {
	urlPostfix := "oidc_idp_metadata"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on setting OIDC IDP Metadata for org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on setting OIDC IDP Metadata for org: %w", err)
	}

	return true, nil
}

// SamlGoLive will set the SAML connection for an org to be live.
func (o *Client) SamlGoLive(orgID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("saml_idp_metadata/go_live/%s", orgID)

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on setting SAML connection to live for org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on setting SAML connection to live for org: %w", err)
	}

	return true, nil
}

// DeleteSamlConnection will delete the SAML connection for an org.
func (o *Client) DeleteSamlConnection(orgID uuid.UUID) (bool, error) {
	urlPostfix := fmt.Sprintf("saml_idp_metadata/%s", orgID)

	queryResponse, err := o.queryHelper.Delete(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on deleting SAML connection for org: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on deleting SAML connection for org: %w", err)
	}

	return true, nil
}

// public methods for managing API Keys

func (o *Client) FetchAPIKey(apiKeyID string) (*models.APIKeyFull, error) {
	urlPostfix := fmt.Sprintf("end_user_api_keys/%s", apiKeyID)

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, nil)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching an API key: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching an API key: %w", err)
	}

	apiKey := &models.APIKeyFull{}
	if err := json.Unmarshal(queryResponse.BodyBytes, apiKey); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to APIKeyFull: %w", err)
	}

	return apiKey, nil
}

func (o *Client) CreateAPIKey(params models.APIKeyCreateParams) (*models.APIKeyNew, error) {
	urlPostfix := "end_user_api_keys"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on creating an API key: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on creating an API key: %w", err)
	}

	apiKey := &models.APIKeyNew{}
	if err := json.Unmarshal(queryResponse.BodyBytes, apiKey); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to APIKeyNew: %w", err)
	}

	return apiKey, nil
}

func (o *Client) ImportAPIKey(params models.APIKeyImportParams) (*models.APIKeyImportedNew, error) {
	urlPostfix := "end_user_api_keys/import"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on importing an API key: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on importing an API key: %w", err)
	}

	apiKey := &models.APIKeyImportedNew{}
	if err := json.Unmarshal(queryResponse.BodyBytes, apiKey); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to APIKeyImportedNew: %w", err)
	}

	return apiKey, nil
}

func (o *Client) UpdateAPIKey(apiKeyID string, params models.APIKeyUpdateParams) (bool, error) {
	urlPostfix := fmt.Sprintf("end_user_api_keys/%s", apiKeyID)

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return false, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Patch(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return false, fmt.Errorf("Error on updating an API key: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on updating an API key: %w", err)
	}

	return true, nil
}

func (o *Client) DeleteAPIKey(apiKeyID string) (bool, error) {
	urlPostfix := fmt.Sprintf("end_user_api_keys/%s", apiKeyID)

	queryResponse, err := o.queryHelper.Delete(o.integrationAPIKey, urlPostfix, nil, nil)
	if err != nil {
		return false, fmt.Errorf("Error on deleting an API key: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return false, fmt.Errorf("Error on deleting an API key: %w", err)
	}

	return true, nil
}

func (o *Client) FetchCurrentAPIKeys(params models.APIKeysQueryParams) (*models.APIKeyResultPage, error) {
	urlPostfix := "end_user_api_keys"

	// assemble the parameters

	queryParams := url.Values{}

	if params.PageNumber != nil {
		queryParams.Add("page_number", strconv.Itoa(*params.PageNumber))
	}
	if params.PageSize != nil {
		queryParams.Add("page_size", strconv.Itoa(*params.PageSize))
	}
	if params.UserID != nil {
		queryParams.Add("user_id", params.UserID.String())
	}
	if params.UserEmail != nil {
		queryParams.Add("user_email", *params.UserEmail)
	}
	if params.OrgID != nil {
		queryParams.Add("org_id", params.OrgID.String())
	}

	// make the request

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on querying API keys: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on querying API keys: %w", err)
	}

	apiKeys := &models.APIKeyResultPage{}
	if err := json.Unmarshal(queryResponse.BodyBytes, apiKeys); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to APIKeyResultPage: %w", err)
	}

	return apiKeys, nil
}

func (o *Client) FetchArchivedAPIKeys(params models.APIKeysQueryParams) (*models.APIKeyResultPage, error) {
	urlPostfix := "end_user_api_keys/archived"

	// assemble the parameters

	queryParams := url.Values{}

	if params.PageNumber != nil {
		queryParams.Add("page_number", strconv.Itoa(*params.PageNumber))
	}
	if params.PageSize != nil {
		queryParams.Add("page_size", strconv.Itoa(*params.PageSize))
	}
	if params.UserID != nil {
		queryParams.Add("user_id", params.UserID.String())
	}
	if params.UserEmail != nil {
		queryParams.Add("user_email", *params.UserEmail)
	}
	if params.OrgID != nil {
		queryParams.Add("org_id", params.OrgID.String())
	}

	// make the request

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on querying archived API keys: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on querying archived API keys: %w", err)
	}

	apiKeys := &models.APIKeyResultPage{}
	if err := json.Unmarshal(queryResponse.BodyBytes, apiKeys); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to APIKeyResultPage: %w", err)
	}

	return apiKeys, nil
}

func (o *Client) ValidatePersonalAPIKey(apiKeyToken string) (*models.PersonalAPIKeyValidation, error) {
	apiKeyValidate, err := o.ValidateAPIKey(apiKeyToken)
	if err != nil {
		return nil, err
	}
	if apiKeyValidate.Org != nil || apiKeyValidate.User == nil {
		return nil, fmt.Errorf("not a personal API Key")
	}
	return &models.PersonalAPIKeyValidation{
		User:     *apiKeyValidate.User,
		Metadata: apiKeyValidate.Metadata,
	}, nil
}

func (o *Client) ValidateOrgAPIKey(apiKeyToken string) (*models.OrgAPIKeyValidation, error) {
	apiKeyValidate, err := o.ValidateAPIKey(apiKeyToken)
	if err != nil {
		return nil, err
	}
	if apiKeyValidate.Org == nil {
		return nil, fmt.Errorf("not an org API Key")
	}
	return &models.OrgAPIKeyValidation{
		Org:       *apiKeyValidate.Org,
		Metadata:  apiKeyValidate.Metadata,
		User:      apiKeyValidate.User,
		UserInOrg: apiKeyValidate.UserInOrg,
	}, nil
}

func (o *Client) ValidateAPIKey(apiKeyToken string) (*models.APIKeyValidation, error) {
	urlPostfix := "end_user_api_keys/validate"

	// assemble the parameters

	type ValidteAPIKey struct {
		APIKeyToken string `json:"api_key_token"`
	}

	bodyParams := ValidteAPIKey{
		APIKeyToken: apiKeyToken,
	}

	bodyJSON, err := json.Marshal(bodyParams)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	// make the request

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on validating an API Key: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		if queryResponse.StatusCode == 429 {
			rateLimitError := &models.ApiKeyRateLimitError{}
			errParsingJsonToEndUserRateLimit := json.Unmarshal(queryResponse.BodyBytes, rateLimitError)
			if errParsingJsonToEndUserRateLimit != nil {
				// this is the case where the caller has hit a PropelAuth rate limit
				return nil, err
			} else {
				// this is the case where the end user's api key has hit a rate limit
				// configured in the PropelAuth dashboard
				return nil, rateLimitError
			}
		}
		return nil, fmt.Errorf("Error on validating an API Key: %w", err)
	}

	apiKeyValidate := &models.APIKeyValidation{}
	if err := json.Unmarshal(queryResponse.BodyBytes, apiKeyValidate); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to APIKeyValidation: %w", err)
	}

	return apiKeyValidate, nil
}

func (o *Client) ValidateImportedAPIKey(apiKeyToken string) (*models.APIKeyValidation, error) {
	urlPostfix := "end_user_api_keys/validate_imported"

	// assemble the parameters

	type ValidteAPIKey struct {
		APIKeyToken string `json:"api_key_token"`
	}

	bodyParams := ValidteAPIKey{
		APIKeyToken: apiKeyToken,
	}

	bodyJSON, err := json.Marshal(bodyParams)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	// make the request

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on validating an API Key: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		if queryResponse.StatusCode == 429 {
			rateLimitError := &models.ApiKeyRateLimitError{}
			errParsingJsonToEndUserRateLimit := json.Unmarshal(queryResponse.BodyBytes, rateLimitError)
			if errParsingJsonToEndUserRateLimit != nil {
				// this is the case where the caller has hit a PropelAuth rate limit
				return nil, err
			} else {
				// this is the case where the end user's api key has hit a rate limit
				// configured in the PropelAuth dashboard
				return nil, rateLimitError
			}
		}
		return nil, fmt.Errorf("Error on validating an Imported API Key: %w", err)
	}

	apiKeyValidate := &models.APIKeyValidation{}
	if err := json.Unmarshal(queryResponse.BodyBytes, apiKeyValidate); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to APIKeyValidation: %w", err)
	}

	return apiKeyValidate, nil
}

func (o *Client) FetchAPIKeyUsage(params models.FetchAPIKeyUsageParams) (*models.APIKeyUsage, error) {
	urlPostfix := "end_user_api_keys/usage"

	// assemble the parameters

	queryParams := url.Values{}

	queryParams.Add("date", params.Date)
	if params.UserID != nil {
		queryParams.Add("user_id", params.UserID.String())
	}
	if params.OrgID != nil {
		queryParams.Add("org_id", params.OrgID.String())
	}
	if params.APIKeyID != nil {
		queryParams.Add("api_key_id", *params.APIKeyID)
	}

	// make the request

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on querying API key usage: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on querying API key usage: %w", err)
	}

	apiKeyUsage := &models.APIKeyUsage{}
	if err := json.Unmarshal(queryResponse.BodyBytes, apiKeyUsage); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to APIKeyUsage: %w", err)
	}

	return apiKeyUsage, nil
}

// VerifyStepUpGrant verifies a step-up MFA grant
func (o *Client) VerifyStepUpGrant(params models.VerifyStepUpGrantRequest) (*models.StepUpMfaVerifyGrantResponse, error) {
	urlPostfix := "mfa/step-up/verify-grant"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	// Make the request
	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on verifying step-up grant: %w", err)
	}

	// Check for common HTTP errors first
	if queryResponse.StatusCode == 401 {
		return nil, fmt.Errorf("integrationAPIKey is incorrect")
	} else if queryResponse.StatusCode == 429 {
		return nil, fmt.Errorf("Rate limit exceeded: %s", queryResponse.BodyText)
	}

	// Success case
	if queryResponse.StatusCode == 200 {
		return &models.StepUpMfaVerifyGrantResponse{
			Success: true,
		}, nil
	}

	// Handle other error cases that require JSON parsing
	var errorResponse map[string]interface{}
	if err := json.Unmarshal(queryResponse.BodyBytes, &errorResponse); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling error response: %w", err)
	}

	// Check specific error conditions
	if errorResponse["error_code"] == "invalid_request_fields" {
		fieldToErrors, ok := errorResponse["field_to_errors"].(map[string]interface{})
		if ok && fieldToErrors["grant"] == "grant_not_found" {
			return &models.StepUpMfaVerifyGrantResponse{
				Success: false,
			}, nil
		}
		return nil, fmt.Errorf("Bad request: %s", queryResponse.BodyText)
	} else if errorResponse["error_code"] == "feature_gated" {
		return nil, fmt.Errorf("This feature isn't available on your current pricing plan")
	}

	return nil, fmt.Errorf("Unknown error when verifying step up grant: %s", queryResponse.BodyText)
}

// VerifyStepUpTotpChallenge verifies a TOTP challenge for step-up MFA
func (o *Client) VerifyStepUpTotpChallenge(params models.VerifyTotpChallengeRequest) (*models.StepUpMfaVerifyTotpResponse, error) {
	urlPostfix := "mfa/step-up/verify-totp"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	// Make the request
	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on verifying TOTP challenge: %w", err)
	}

	// Check for HTTP errors first
	if queryResponse.StatusCode == 401 {
		return nil, fmt.Errorf("integrationAPIKey is incorrect")
	} else if queryResponse.StatusCode == 429 {
		return nil, fmt.Errorf("Rate limit exceeded: %s", queryResponse.BodyText)
	}

	// Success case
	if queryResponse.StatusCode == 200 {
		var responseData map[string]interface{}
		if err := json.Unmarshal(queryResponse.BodyBytes, &responseData); err != nil {
			return nil, fmt.Errorf("Error on unmarshalling response: %w", err)
		}

		stepUpGrant, ok := responseData["step_up_grant"].(string)
		if !ok {
			return nil, fmt.Errorf("Missing or invalid step_up_grant in response")
		}

		return &models.StepUpMfaVerifyTotpResponse{
			StepUpGrant: stepUpGrant,
		}, nil
	}

	// Handle other error cases that require JSON parsing
	var errorResponse map[string]interface{}
	if err := json.Unmarshal(queryResponse.BodyBytes, &errorResponse); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling error response: %w", err)
	}

	// Check specific error conditions
	errorCode, _ := errorResponse["error_code"].(string)
	switch errorCode {
	case "user_not_found":
		return nil, fmt.Errorf("User not found")
	case "mfa_not_enabled":
		return nil, fmt.Errorf("MFA not enabled for this user")
	case "incorrect_mfa_code":
		return nil, fmt.Errorf("Incorrect MFA code")
	case "invalid_request_fields":
		return nil, fmt.Errorf("Bad request: %s", queryResponse.BodyText)
	case "feature_gated":
		return nil, fmt.Errorf("This feature isn't available on your current pricing plan")
	}

	return nil, fmt.Errorf("Unknown error when verifying TOTP challenge: %s", queryResponse.BodyText)
}

func (o *Client) SendSmsMfaCode(params models.SendSmsMfaCodeRequest) (*models.SendSmsMfaCodeResponse, error) {
	urlPostfix := "mfa/step-up/phone/send"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	// Make the request
	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on sending sms mfa code: %w", err)
	}

	// Check for HTTP errors first
	if queryResponse.StatusCode == 401 {
		return nil, fmt.Errorf("integrationAPIKey is incorrect")
	} else if queryResponse.StatusCode == 429 {
		return nil, fmt.Errorf("Rate limit exceeded: %s", queryResponse.BodyText)
	}

	// Success case
	if queryResponse.StatusCode == 200 {
		var responseData map[string]interface{}
		if err := json.Unmarshal(queryResponse.BodyBytes, &responseData); err != nil {
			return nil, fmt.Errorf("Error on unmarshalling response: %w", err)
		}

		challengeID, ok := responseData["challenge_id"].(string)
		if !ok {
			return nil, fmt.Errorf("Missing or invalid challenge_id in response")
		}

		return &models.SendSmsMfaCodeResponse{
			ChallengeID: challengeID,
		}, nil
	}

	// Handle other error cases that require JSON parsing
	var errorResponse map[string]interface{}
	if err := json.Unmarshal(queryResponse.BodyBytes, &errorResponse); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling error response: %w", err)
	}

	// Check specific error conditions
	errorCode, _ := errorResponse["error_code"].(string)
	switch errorCode {
	case "user_not_found":
		return nil, fmt.Errorf("User not found")
	case "mfa_not_enabled":
		return nil, fmt.Errorf("MFA not enabled for this user")
	case "invalid_request_fields":
		return nil, fmt.Errorf("Bad request: %s", queryResponse.BodyText)
	case "feature_gated":
		return nil, fmt.Errorf("This feature isn't available on your current pricing plan")
	}

	return nil, fmt.Errorf("Error on sending sms mfa code: %s", queryResponse.BodyText)
}

func (o *Client) VerifySmsChallenge(params models.VerifySmsChallengeRequest) (*models.VerifySmsChallengeResponse, error) {
	urlPostfix := "mfa/step-up/phone/verify"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on verifying sms challenge: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on verifying sms challenge: %w", err)
	}

	stepUpGrant := &models.VerifySmsChallengeResponse{}
	if err := json.Unmarshal(queryResponse.BodyBytes, stepUpGrant); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to VerifySmsChallengeResponse: %w", err)
	}

	return stepUpGrant, nil
}

func (o *Client) FetchUserMfaMethods(UserID uuid.UUID) (*models.FetchUserMfaMethodsResponse, error) {
	urlPostfix := fmt.Sprintf("user/%s/mfa", UserID)

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, nil)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching user mfa methods: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching user mfa methods: %w", err)
	}

	mfaMethods := &models.FetchUserMfaMethodsResponse{}
	if err := json.Unmarshal(queryResponse.BodyBytes, mfaMethods); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to FetchUserMfaMethodsResponse: %w", err)
	}

	return mfaMethods, nil
}

// public methods for misc functionality

// CreateAccessToken creates an access token.
func (o *Client) CreateAccessToken(userID uuid.UUID, durationInMinutes int, createAccessTokenOptions ...models.CreateAccessTokenOptions) (*models.AccessToken, error) {
	urlPostfix := "access_token"

	// assemble body params

	type CreateAccessToken struct {
		UserID            uuid.UUID  `json:"user_id"`
		DurationInMinutes int        `json:"duration_in_minutes"`
		ActiveOrgId       *uuid.UUID `json:"active_org_id,omitempty"`
	}

	bodyParams := CreateAccessToken{
		UserID:            userID,
		DurationInMinutes: durationInMinutes,
	}

	if len(createAccessTokenOptions) == 1 {
		bodyParams.ActiveOrgId = createAccessTokenOptions[0].ActiveOrgId
	}

	bodyJSON, err := json.Marshal(bodyParams)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	// make the request

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on creating access token: %w", err)
	}

	if queryResponse.StatusCode != 200 {
		switch statusCode := queryResponse.StatusCode; statusCode {
		case 401:
			return nil, fmt.Errorf("API Key is incorrect")
		case 400:
			return nil, fmt.Errorf("Bad request: %s", queryResponse.BodyText)
		case 403:
			return nil, fmt.Errorf("User not found")
		case 404:
			return nil, fmt.Errorf("Access token creation not enabled")
		default:
			return nil, fmt.Errorf("Unknown error when creating access token. Status code: %s. Body: %s", strconv.Itoa(queryResponse.StatusCode), queryResponse.BodyText)
		}
	}

	accessToken := &models.AccessToken{}
	if err := json.Unmarshal(queryResponse.BodyBytes, accessToken); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to AccessToken: %w", err)
	}

	return accessToken, nil
}

// CreateMagicLink will create (but not send) a link to let a user sign in without a password.
func (o *Client) CreateMagicLink(params models.CreateMagicLinkParams) (*models.CreateMagicLinkResponse, error) {
	urlPostfix := "magic_link"

	bodyJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("Error on marshalling body params: %w", err)
	}

	queryResponse, err := o.queryHelper.Post(o.integrationAPIKey, urlPostfix, nil, bodyJSON)
	if err != nil {
		return nil, fmt.Errorf("Error on creating magic link: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on creating magic link: %w", err)
	}

	magicLink := &models.CreateMagicLinkResponse{}
	if err := json.Unmarshal(queryResponse.BodyBytes, magicLink); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to CreateMagicLinkResponse: %w", err)
	}

	return magicLink, nil
}

func (o *Client) FetchUserSignupQueryParameters(UserID uuid.UUID) (*models.UserSignupQueryParamsResponse, error) {
	urlPostfix := fmt.Sprintf("user/%s/signup_query_parameters", UserID)

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, nil)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching user signup query params: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching user signup query params: %w", err)
	}

	queryParams := &models.UserSignupQueryParamsResponse{}
	if err := json.Unmarshal(queryResponse.BodyBytes, queryParams); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to UserSignupQueryParamsResponse: %w", err)
	}

	return queryParams, nil
}

func (o *Client) FetchEmployeeByID(employeeID uuid.UUID) (*models.FetchEmployeeByIDResponse, error) {
	urlPostfix := fmt.Sprintf("employee/%s", employeeID)

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, nil)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching employee by id: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching employee by id: %w", err)
	}

	employee := &models.FetchEmployeeByIDResponse{}
	if err := json.Unmarshal(queryResponse.BodyBytes, employee); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to FetchEmployeeByIDResponse: %w", err)
	}

	return employee, nil
}

// methods to fetch user insights report data

// FetchUserTopInviterReport will fetch the latest report on which users are the
// most frequent inviters. Default pagination is page size of 10 and page number 0.
// Valid reportInterval values include "30", "60", and "90" for 30/60/90 days respectively.
// Default reportInterval is 30 days.
func (o *Client) FetchUserTopInviterReport(reportInterval *string, pagination *models.ReportPagination) (*models.UserReport, error) {
	queryParams := url.Values{}

	if pagination != nil {
		if pagination.PageSize != nil {
			queryParams.Add("page_size", strconv.Itoa(*pagination.PageSize))
		}
		if pagination.PageNumber != nil {
			queryParams.Add("page_number", strconv.Itoa(*pagination.PageNumber))
		}
	}

	if reportInterval != nil {
		validReportIntervals := []string{"30", "60", "90"}
		if !slices.Contains(validReportIntervals, *reportInterval) {
			return nil, fmt.Errorf("Only `30`, `60`, or `90` are valid values for reportInterval")
		}
		queryParams.Add("report_interval", *reportInterval)
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, "user_report/top_inviter", queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	report := &models.UserReport{}
	if err := json.Unmarshal(queryResponse.BodyBytes, report); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to UserReport: %w", err)
	}

	return report, nil
}

// FetchUserChampionReport will fetch the latest report on which users are champions.
// Default pagination is page size of 10 and page number of 0.
// Valid reportInterval values include "30", "60", and "90" for 30/60/90 days respectively.
// Default reportInterval is 30 days.
func (o *Client) FetchUserChampionReport(reportInterval *string, pagination *models.ReportPagination) (*models.UserReport, error) {
	queryParams := url.Values{}

	if pagination != nil {
		if pagination.PageSize != nil {
			queryParams.Add("page_size", strconv.Itoa(*pagination.PageSize))
		}
		if pagination.PageNumber != nil {
			queryParams.Add("page_number", strconv.Itoa(*pagination.PageNumber))
		}
	}

	if reportInterval != nil {
		validReportIntervals := []string{"30", "60", "90"}
		if !slices.Contains(validReportIntervals, *reportInterval) {
			return nil, fmt.Errorf("Only `30`, `60`, or `90` are valid values for reportInterval")
		}
		queryParams.Add("report_interval", *reportInterval)
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, "user_report/champion", queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	report := &models.UserReport{}
	if err := json.Unmarshal(queryResponse.BodyBytes, report); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to UserReport: %w", err)
	}

	return report, nil
}

// FetchUserChurnReport will fetch the latest report on which users have churned.
// Default pagination is page size of 10 and page number of 0.
// Valid reportInterval values include "7", "14", and "30" for 7/14/30 days respectively.
// Default reportInterval is 7 days.
func (o *Client) FetchUserChurnReport(reportInterval *string, pagination *models.ReportPagination) (*models.UserReport, error) {
	queryParams := url.Values{}

	if pagination != nil {
		if pagination.PageSize != nil {
			queryParams.Add("page_size", strconv.Itoa(*pagination.PageSize))
		}
		if pagination.PageNumber != nil {
			queryParams.Add("page_number", strconv.Itoa(*pagination.PageNumber))
		}
	}

	if reportInterval != nil {
		validReportIntervals := []string{"7", "14", "30"}
		if !slices.Contains(validReportIntervals, *reportInterval) {
			return nil, fmt.Errorf("Only `7`, `14`, or `30` are valid values for reportInterval")
		}
		queryParams.Add("report_interval", *reportInterval)
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, "user_report/churn", queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	report := &models.UserReport{}
	if err := json.Unmarshal(queryResponse.BodyBytes, report); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to UserReport: %w", err)
	}

	return report, nil
}

// FetchUserReengagementReport will fetch the latest report on which users have reengaged.
// Default pagination is page size of 10 and page number of 0.
// Valid reportInterval values include "Weekly" or "Monthly". Default reportInterval is Weekly.
func (o *Client) FetchUserReengagementReport(reportInterval *string, pagination *models.ReportPagination) (*models.UserReport, error) {
	queryParams := url.Values{}

	if pagination != nil {
		if pagination.PageSize != nil {
			queryParams.Add("page_size", strconv.Itoa(*pagination.PageSize))
		}
		if pagination.PageNumber != nil {
			queryParams.Add("page_number", strconv.Itoa(*pagination.PageNumber))
		}
	}

	if reportInterval != nil {
		validReportIntervals := []string{"Weekly", "Monthly"}
		if !slices.Contains(validReportIntervals, *reportInterval) {
			return nil, fmt.Errorf("Only `Weekly` or `Monthly` are valid values for reportInterval")
		}
		queryParams.Add("report_interval", *reportInterval)
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, "user_report/reengagement", queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	report := &models.UserReport{}
	if err := json.Unmarshal(queryResponse.BodyBytes, report); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to UserReport: %w", err)
	}

	return report, nil
}

// FetchOrgGrowthReport will fetch the latest report on which orgs have grown most.
// Default pagination is page size of 10 and page number 0.
// Valid reportInterval values include "30", "60", and "90" for 30/60/90 days respectively.
// Default reportInterval is 30 days.
func (o *Client) FetchOrgGrowthReport(reportInterval *string, pagination *models.ReportPagination) (*models.OrgReport, error) {
	queryParams := url.Values{}

	if pagination != nil {
		if pagination.PageSize != nil {
			queryParams.Add("page_size", strconv.Itoa(*pagination.PageSize))
		}
		if pagination.PageNumber != nil {
			queryParams.Add("page_number", strconv.Itoa(*pagination.PageNumber))
		}
	}

	if reportInterval != nil {
		validReportIntervals := []string{"30", "60", "90"}
		if !slices.Contains(validReportIntervals, *reportInterval) {
			return nil, fmt.Errorf("Only `30`, `60`, or `90` are valid values for reportInterval")
		}
		queryParams.Add("report_interval", *reportInterval)
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, "org_report/growth", queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	report := &models.OrgReport{}
	if err := json.Unmarshal(queryResponse.BodyBytes, report); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to OrgReport: %w", err)
	}

	return report, nil
}

// FetchOrgAttritionReport will fetch the latest report on which orgs have the most attrition.
// Default pagination is page size of 10 and page number of 0.
// Valid reportInterval values include "30", "60", and "90" for 30/60/90 days respectively.
// Default reportInterval is 30 days.
func (o *Client) FetchOrgAttritionReport(reportInterval *string, pagination *models.ReportPagination) (*models.OrgReport, error) {
	queryParams := url.Values{}

	if pagination != nil {
		if pagination.PageSize != nil {
			queryParams.Add("page_size", strconv.Itoa(*pagination.PageSize))
		}
		if pagination.PageNumber != nil {
			queryParams.Add("page_number", strconv.Itoa(*pagination.PageNumber))
		}
	}

	if reportInterval != nil {
		validReportIntervals := []string{"30", "60", "90"}
		if !slices.Contains(validReportIntervals, *reportInterval) {
			return nil, fmt.Errorf("Only `30`, `60`, or `90` are valid values for reportInterval")
		}
		queryParams.Add("report_interval", *reportInterval)
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, "org_report/attrition", queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	report := &models.OrgReport{}
	if err := json.Unmarshal(queryResponse.BodyBytes, report); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to OrgReport: %w", err)
	}

	return report, nil
}

// FetchOrgChurnReport will fetch the latest report on which orgs have churned.
// Default pagination is page size of 10 and page number of 0.
// Valid reportInterval values include "7", "14", and "30" for 7/14/30 days respectively.
// Default reportInterval is 7 days.
func (o *Client) FetchOrgChurnReport(reportInterval *string, pagination *models.ReportPagination) (*models.OrgReport, error) {
	queryParams := url.Values{}

	if pagination != nil {
		if pagination.PageSize != nil {
			queryParams.Add("page_size", strconv.Itoa(*pagination.PageSize))
		}
		if pagination.PageNumber != nil {
			queryParams.Add("page_number", strconv.Itoa(*pagination.PageNumber))
		}
	}

	if reportInterval != nil {
		validReportIntervals := []string{"7", "14", "30"}
		if !slices.Contains(validReportIntervals, *reportInterval) {
			return nil, fmt.Errorf("Only `7`, `14`, or `30` are valid values for reportInterval")
		}
		queryParams.Add("report_interval", *reportInterval)
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, "org_report/churn", queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	report := &models.OrgReport{}
	if err := json.Unmarshal(queryResponse.BodyBytes, report); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to OrgReport: %w", err)
	}

	return report, nil
}

// FetchOrgReengagementReport will fetch the latest report on which orgs have reengaged.
// Default pagination is page size of 10 and page number of 0.
// Valid reportInterval values include "Weekly" or "Monthly". Default reportInterval is Weekly.
func (o *Client) FetchOrgReengagementReport(reportInterval *string, pagination *models.ReportPagination) (*models.OrgReport, error) {
	queryParams := url.Values{}

	if pagination != nil {
		if pagination.PageSize != nil {
			queryParams.Add("page_size", strconv.Itoa(*pagination.PageSize))
		}
		if pagination.PageNumber != nil {
			queryParams.Add("page_number", strconv.Itoa(*pagination.PageNumber))
		}
	}

	if reportInterval != nil {
		validReportIntervals := []string{"Weekly", "Monthly"}
		if !slices.Contains(validReportIntervals, *reportInterval) {
			return nil, fmt.Errorf("Only `Weekly` or `Monthly` are valid values for reportInterval")
		}
		queryParams.Add("report_interval", *reportInterval)
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, "org_report/reengagement", queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching report: %w", err)
	}

	report := &models.OrgReport{}
	if err := json.Unmarshal(queryResponse.BodyBytes, report); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to OrgReport: %w", err)
	}

	return report, nil
}

// FetchChartMetricData will fetch the chart metric data for the specified cadence and interval.
// Valid `cadence` values include "Daily", "Weekly", or "Monthly". Default cadence is Daily.
// Default startDate is 30 days ago. Default endDate is today.
// Valid `chartMetric` values include "signups", "orgs_created", "active_orgs", or "active_users".
func (o *Client) FetchChartMetricData(chartMetric string, cadence *string, chartRange *models.ChartRange) (*models.ChartData, error) {
	validChartMetrics := []string{"signups", "orgs_created", "active_orgs", "active_users"}
	if !slices.Contains(validChartMetrics, chartMetric) {
		return nil, fmt.Errorf("Only `signups`, `orgs_created`, `active_orgs`, or `active_users` are valid values for chartMetric")
	}
	urlPostfix := fmt.Sprintf("chart_metrics/%s", chartMetric)

	queryParams := url.Values{}

	if chartRange != nil {
		if chartRange.StartDate != nil {
			if !o.validationHelper.IsValidIsoDate(*chartRange.StartDate) {
				return nil, fmt.Errorf("startDate must be in the format YYYY-MM-DD")
			}
			queryParams.Add("start_date", *chartRange.StartDate)
		}
		if chartRange.EndDate != nil {
			if !o.validationHelper.IsValidIsoDate(*chartRange.EndDate) {
				return nil, fmt.Errorf("endDate must be in the format YYYY-MM-DD")
			}
			queryParams.Add("end_date", *chartRange.EndDate)
		}
	}

	if cadence != nil {
		validCadences := []string{"Daily", "Weekly", "Monthly"}
		if !slices.Contains(validCadences, *cadence) {
			return nil, fmt.Errorf("Only `Daily`, `Weekly`, or `Monthly` are valid values for cadence")
		}
		queryParams.Add("cadence", *cadence)
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching chart data: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching chart data: %w", err)
	}

	chartData := &models.ChartData{}
	if err := json.Unmarshal(queryResponse.BodyBytes, chartData); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to ChartData: %w", err)
	}

	return chartData, nil
}

func (o *Client) FetchOrgScimGroups(params models.FetchOrgScimGroupsRequest) (*models.ScimGroupResultPage, error) {
	urlPostfix := fmt.Sprintf("scim/%s/groups", params.OrgID)

	queryParams := url.Values{}

	if params.PageNumber != nil {
		queryParams.Add("page_number", strconv.Itoa(*params.PageNumber))
	}
	if params.PageSize != nil {
		queryParams.Add("page_size", strconv.Itoa(*params.PageSize))
	}
	if params.UserID != nil {
		queryParams.Add("user_id", params.UserID.String())
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching org SCIM groups: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching org SCIM groups: %w", err)
	}

	groups := &models.ScimGroupResultPage{}
	if err := json.Unmarshal(queryResponse.BodyBytes, groups); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to ScimGroupResultPage: %w", err)
	}

	return groups, nil
}

func (o *Client) FetchScimGroup(params models.FetchScimGroupRequest) (*models.ScimGroup, error) {
	urlPostfix := fmt.Sprintf("scim/%s/groups/%s", params.OrgID, params.GroupID)

	queryParams := url.Values{}

	if params.MembersPageNumber != nil {
		queryParams.Add("members_page_number", strconv.Itoa(*params.MembersPageNumber))
	}
	if params.MembersPageSize != nil {
		queryParams.Add("members_page_size", strconv.Itoa(*params.MembersPageSize))
	}

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, queryParams)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching SCIM group: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching SCIM group: %w", err)
	}

	scimGroup := &models.ScimGroup{}
	if err := json.Unmarshal(queryResponse.BodyBytes, scimGroup); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to ScimGroup: %w", err)
	}

	return scimGroup, nil
}

func (o *Client) FetchUserOAuthTokens(userID uuid.UUID) (*models.SocialLoginTokensResponse, error) {
	urlPostfix := fmt.Sprintf("user/%s/oauth_token", userID)

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, nil)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching user OAuth tokens: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching user OAuth tokens: %w", err)
	}

	tokens := &models.SocialLoginTokensResponse{}
	if err := json.Unmarshal(queryResponse.BodyBytes, tokens); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to SocialLoginTokensResponse: %w", err)
	}

	return tokens, nil
}

func (o *Client) FetchFreshTokenFromProvider(userID uuid.UUID, provider models.SocialLoginTokenProvider) (*models.SocialLoginToken, error) {
	urlPostfix := fmt.Sprintf("user/%s/%s/fresh_token", userID, provider)

	queryResponse, err := o.queryHelper.Get(o.integrationAPIKey, urlPostfix, nil)
	if err != nil {
		return nil, fmt.Errorf("Error on fetching fresh user OAuth token: %w", err)
	}

	if err := o.returnErrorMessageIfNotOk(queryResponse); err != nil {
		return nil, fmt.Errorf("Error on fetching fresh user OAuth token: %w", err)
	}

	token := &models.SocialLoginToken{}
	if err := json.Unmarshal(queryResponse.BodyBytes, token); err != nil {
		return nil, fmt.Errorf("Error on unmarshalling bytes to SocialLoginToken: %w", err)
	}

	return token, nil
}

// public methods around authorization

// GetUser will get a user from a JWT token. From there you get orgs the user is in, and validate the user's
// permissions or roles. See the UserFromToken type for more info.
func (o *Client) GetUser(authHeader string) (*models.UserFromToken, error) {
	accessToken, err := o.validationHelper.ExtractTokenFromAuthorizationHeader(authHeader)
	if err != nil {
		return nil, fmt.Errorf("Error on extracting token from authorization header: %w", err)
	}

	user, err := o.validationHelper.ValidateAccessTokenAndGetUser(accessToken, o.tokenVerificationMetadata)
	if err != nil {
		return nil, fmt.Errorf("Error on validating access token and getting user: %w", err)
	}

	return user, nil
}

// private method to handle errors

func (o *Client) returnErrorMessageIfNotOk(queryResponse *helpers.QueryResponse) error {
	if queryResponse.StatusCode != 200 && queryResponse.StatusCode != 204 {
		switch statusCode := queryResponse.StatusCode; statusCode {
		case 401:
			return fmt.Errorf("API Key is incorrect")
		case 400:
			return fmt.Errorf("Bad request: %s", queryResponse.BodyText)
		case 404:
			return fmt.Errorf("API not found")
		case 426:
			return fmt.Errorf("Cannot use organizations unless B2B support is enabled--enable it in your PropelAuth dashboard")
		case 429:
			return fmt.Errorf("%s", queryResponse.BodyText)
		default:
			return fmt.Errorf("Unknown error when performing operation. Status code: %s. Body: %s", strconv.Itoa(queryResponse.StatusCode), queryResponse.BodyText)
		}
	}

	return nil
}
