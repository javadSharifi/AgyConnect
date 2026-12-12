package launcher

import (
	"os/exec"
	"strconv"
	"strings"
)

// ownsProxyListener checks the kernel socket listing for the proxy's IPv4 loopback listener.
func ownsProxyListener(pid, port int) bool {
	portText := strconv.Itoa(port)
	out, err := exec.Command("/usr/sbin/lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-i4TCP:"+portText, "-sTCP:LISTEN", "-Fn").Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		if line == "n127.0.0.1:"+portText {
			return true
		}
	}
	return false
}
