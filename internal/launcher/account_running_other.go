//go:build !darwin

package launcher

func (a *AppControllerAdapter) IsRunning() bool { return a.MainRunning() }
