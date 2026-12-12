package agentsession

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/xlfe/pivb/internal/awsroles"
	"github.com/xlfe/pivb/internal/sessionapi"
	"github.com/xlfe/pivb/internal/tokenapi"
)

type awsMint func(context.Context) (sessionapi.AWSCredentials, error)

type pendingAWS struct {
	done   chan struct{}
	result sessionapi.AWSCredentials
	err    error
}

type awsCache struct {
	ctx       context.Context
	mint      awsMint
	now       func() time.Time
	mu        sync.Mutex
	current   sessionapi.AWSCredentials
	pending   *pendingAWS
	cooldown  time.Time
	lastError error
}

func (c *awsCache) get(ctx context.Context) (sessionapi.AWSCredentials, error) {
	c.mu.Lock()
	if err := c.ctx.Err(); err != nil {
		c.mu.Unlock()
		return sessionapi.AWSCredentials{}, err
	}
	now := c.now()
	if c.current.Expiration.Sub(now) >= 17*time.Minute {
		result := c.current
		c.mu.Unlock()
		return result, nil
	}
	if now.Before(c.cooldown) {
		result, err := c.fallback(now, c.lastError)
		c.mu.Unlock()
		return result, err
	}
	pending := c.pending
	if pending == nil {
		pending = &pendingAWS{done: make(chan struct{})}
		c.pending = pending
		go c.renew(pending)
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return sessionapi.AWSCredentials{}, ctx.Err()
	case <-c.ctx.Done():
		return sessionapi.AWSCredentials{}, c.ctx.Err()
	case <-pending.done:
		return pending.result, pending.err
	}
}

func (c *awsCache) renew(p *pendingAWS) {
	defer close(p.done)
	ctx, cancel := context.WithTimeout(c.ctx, 50*time.Second)
	defer cancel()
	result, err := c.mint(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending = nil
	if c.ctx.Err() != nil {
		p.err = c.ctx.Err()
		return
	}
	if err == nil {
		c.current = result
		p.result = result
		return
	}
	now := c.now()
	var apiErr *tokenapi.APIError
	var exchangeErr *awsroles.ExchangeError
	if errors.As(err, &exchangeErr) || (errors.As(err, &apiErr) && apiErr.Code == tokenapi.CodeTouchTimeout) {
		c.cooldown = now.Add(time.Minute)
		c.lastError = err
	}
	p.result, p.err = c.fallback(now, err)
}

func (c *awsCache) fallback(now time.Time, err error) (sessionapi.AWSCredentials, error) {
	if c.current.Expiration.Sub(now) > 10*time.Minute {
		return c.current, nil
	}
	return sessionapi.AWSCredentials{}, err
}

func (c *awsCache) clear() {
	c.mu.Lock()
	c.current = sessionapi.AWSCredentials{}
	c.mu.Unlock()
}
