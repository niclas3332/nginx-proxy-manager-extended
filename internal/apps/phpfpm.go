package apps

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// phpFPMConfig returns the php-fpm config of one instance of PHP app a (Ruling 22): one ondemand pool on
// 127.0.0.1:port with the ping path of the health check, the process environment env (NAME=value) as env[] lines
// (clear_env keeps everything else away from the workers) and the app's PHP limits; open_basedir is the version's app
// folder, <app>/data and <app>/tmp. appDir is <data>/apps/<id>, vid the version to run.
//
// php-fpm reads the file with PHP's INI parser: inside double quotes it expands ${NAME}, and a backslash before '\',
// '$' or '"' (also before the closing quote) is dropped. A value the parser would change (iniSafe) is refused, never
// written.
func phpFPMConfig(a App, vid, appDir string, port int, env []string) (string, error) {
	tmp := filepath.Join(appDir, "tmp")
	if err := checkINIValue("the data folder", tmp); err != nil {
		return "", err
	}
	data := filepath.Join(appDir, "data")
	root := filepath.Join(appDir, "versions", vid, "app")
	p := a.Config.PHP

	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("[global]")
	line("error_log = \"%s\"", tmp+"/php-fpm.log")
	line("")
	line("[app]")
	line("listen = 127.0.0.1:%d", port)
	line("pm = ondemand")
	line("pm.max_children = %d", p.MaxChildren)
	line("pm.process_idle_timeout = 60s")
	line("request_terminate_timeout = %d", p.MaxExecutionSeconds+10)
	line("ping.path = %s", fcgiPingPath)
	line("ping.response = pong")
	line("catch_workers_output = yes")
	line("clear_env = yes")
	for _, e := range env {
		name, value, ok := strings.Cut(e, "=")
		if !ok || !envNameRe.MatchString(name) {
			return "", fmt.Errorf("apps: invalid environment entry for php-fpm")
		}
		if err := checkINIValue(name, value); err != nil {
			return "", err
		}
		line("env[%s] = \"%s\"", name, value)
	}
	for _, v := range []struct{ key, value string }{
		{"open_basedir", root + ":" + data + ":" + tmp},
		{"memory_limit", strconv.Itoa(p.MemoryLimitMB) + "M"},
		{"upload_max_filesize", strconv.Itoa(p.UploadMaxMB) + "M"},
		{"post_max_size", strconv.Itoa(p.UploadMaxMB) + "M"},
		{"max_execution_time", strconv.Itoa(p.MaxExecutionSeconds)},
		{"sys_temp_dir", tmp},
		{"upload_tmp_dir", tmp},
		{"session.save_path", filepath.Join(data, "sessions")},
	} {
		if err := checkINIValue(v.key, v.value); err != nil {
			return "", err
		}
		line("php_admin_value[%s] = \"%s\"", v.key, v.value)
	}
	return b.String(), nil
}

func checkINIValue(name, value string) error {
	if !iniSafe(value) {
		return fmt.Errorf("apps: the value of %s cannot be written into the php-fpm config (%s)", name, iniRule)
	}
	return nil
}

const iniRule = `no ", line break, ${, \\, \$ or trailing \`

// iniSafe reports whether PHP's INI parser reads value back unchanged between double quotes: no '"', no line break,
// no "${" (variable expansion), no backslash before '\' or '$' and no trailing backslash (it would escape the quote).
func iniSafe(value string) bool {
	return !strings.ContainsAny(value, "\"\r\n") && !strings.Contains(value, "${") &&
		!strings.Contains(value, `\\`) && !strings.Contains(value, `\$`) && !strings.HasSuffix(value, `\`)
}
