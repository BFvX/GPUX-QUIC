package gpux

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWarmupWinnerAndCleanup(t *testing.T) {
	starts := make(chan int, 3)
	freed := make(chan *session, 3)
	slots := [3]chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})}
	ss := [3]*session{{}, {}, {}}
	result := make(chan *session, 1)
	go func() {
		got, _ := firstAuthenticated(context.Background(), func(i int) (*session, error) {
			starts <- i
			<-slots[i]
			return ss[i], nil
		}, func(s *session) { freed <- s })
		result <- got
	}()
	for range 3 {
		select {
		case <-starts:
		case <-time.After(2 * time.Second):
			t.Fatal("start blocked")
		}
	}
	close(slots[2])
	select {
	case got := <-result:
		if got != ss[2] {
			t.Fatal("wrong winner")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waited for losing dial")
	}
	close(slots[1])
	close(slots[0])
	seen := map[*session]bool{}
	for range 2 {
		select {
		case s := <-freed:
			seen[s] = true
		case <-time.After(2 * time.Second):
			t.Fatal("unclosed losing connection")
		}
	}
	if !seen[ss[0]] || !seen[ss[1]] || seen[ss[2]] {
		t.Fatal("wrong cleanup")
	}
}
func TestWarmupErrorsAndCancellation(t *testing.T) {
	failed := errors.New("test failure")
	_, e := firstAuthenticated(context.Background(), func(i int) (*session, error) { return nil, failed }, func(*session) { t.Error("nil discard") })
	if !errors.Is(e, failed) {
		t.Fatal("lost error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	start := make(chan int, 3)
	free := make(chan int, 3)
	stop := make(chan error, 1)
	go func() {
		_, e := firstAuthenticated(ctx, func(i int) (*session, error) { start <- 1; <-ctx.Done(); return &session{}, nil }, func(*session) { free <- 1 })
		stop <- e
	}()
	for range 3 {
		select {
		case <-start:
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}
	}
	cancel()
	select {
	case e := <-stop:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("did not cancel")
	}
	for range 3 {
		select {
		case <-free:
		case <-time.After(time.Second):
			t.Fatal("orphan")
		}
	}
	_, e = firstAuthenticated(ctx, func(i int) (*session, error) { t.Error("attempt after cancellation"); return nil, nil }, func(*session) {})
	if !errors.Is(e, context.Canceled) {
		t.Fatal("already cancelled")
	}
}
