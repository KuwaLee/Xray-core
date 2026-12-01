package account

import (
	"sync"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"google.golang.org/protobuf/proto"
)

func (a *Account) AsAccount() (protocol.Account, error) {
	if a.Username == "" {
		return nil, errors.New("shadowquic: username is empty")
	}
	return &MemoryAccount{
		Username: a.Username,
		Password: a.Password,
	}, nil
}

// MemoryAccount is a ShadowQUIC user. JLS authenticates the pair; the
// username identifies the user afterwards.
type MemoryAccount struct {
	Username string
	Password string
}

func (a *MemoryAccount) Equals(other protocol.Account) bool {
	if b, ok := other.(*MemoryAccount); ok {
		return a.Username == b.Username && a.Password == b.Password
	}
	return false
}

func (a *MemoryAccount) ToProto() proto.Message {
	return &Account{
		Username: a.Username,
		Password: a.Password,
	}
}

// Validator holds the users of a ShadowQUIC inbound, keyed by username.
type Validator struct {
	mu    sync.RWMutex
	users map[string]*protocol.MemoryUser
}

func NewValidator() *Validator {
	return &Validator{users: make(map[string]*protocol.MemoryUser)}
}

func (v *Validator) Add(user *protocol.MemoryUser) error {
	account, ok := user.Account.(*MemoryAccount)
	if !ok {
		return errors.New("shadowquic: not a shadowquic account")
	}
	// The username already identifies the user, so it stands in for the email
	// (stats, access log, routing "user" rules, API removal) when none is set.
	if user.Email == "" {
		user.Email = account.Username
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, exists := v.users[account.Username]; exists {
		return errors.New("shadowquic: user ", account.Username, " already exists")
	}
	v.users[account.Username] = user
	return nil
}

func (v *Validator) DelByEmail(email string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for name, user := range v.users {
		if user.Email == email {
			delete(v.users, name)
			return nil
		}
	}
	return errors.New("shadowquic: user ", email, " not found")
}

// Get returns the user with the given username, or nil.
func (v *Validator) Get(username string) *protocol.MemoryUser {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.users[username]
}

func (v *Validator) GetByEmail(email string) *protocol.MemoryUser {
	v.mu.RLock()
	defer v.mu.RUnlock()
	for _, user := range v.users {
		if user.Email == email {
			return user
		}
	}
	return nil
}

func (v *Validator) GetAll() []*protocol.MemoryUser {
	v.mu.RLock()
	defer v.mu.RUnlock()
	users := make([]*protocol.MemoryUser, 0, len(v.users))
	for _, user := range v.users {
		users = append(users, user)
	}
	return users
}

func (v *Validator) GetCount() int64 {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return int64(len(v.users))
}

// Credentials returns every username/password pair, for JLS authentication.
func (v *Validator) Credentials() []*MemoryAccount {
	v.mu.RLock()
	defer v.mu.RUnlock()
	accounts := make([]*MemoryAccount, 0, len(v.users))
	for _, user := range v.users {
		accounts = append(accounts, user.Account.(*MemoryAccount))
	}
	return accounts
}
