package main

// ===== 隐藏管理后台（--sudo admin）=====
//
// 触发方式（双条件，缺一不可）：
//   goosehost --sudo admin <子命令>
//   GOOSEHOST_SUDO=1 goosehost admin <子命令>
//
// 可见性：本文件不参与 printHelp / printSubHelp / 未知命令提示，
// 不带 --sudo 时 "admin" 只是一个普通的未知命令，帮助里查不到任何管理命令。
// 隐藏只是为了不把管理命令摆到普通用户面前，不是权限边界。
//
// 凭证：管理员 Supabase 登录会话 JWT（Bearer eyJ...），与 gooseh- API Key 完全分离。
// 后端 enforceApiKeyScope 只拦 gooseh- 访问白名单外接口；会话 JWT 由 requireAdmin
// 按 ADMIN_USER_IDS / ADMIN_READONLY_USER_IDS 判角色，只读闸门再拦所有非 GET 写操作。
// 也就是说，真正的权限判定始终在 Worker，CLI 只负责携带凭证、二次确认与展示。

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ---------- 会话存储：按实例地址分开，与普通 API Key 互不干扰 ----------

type AdminSession struct {
	JWT     string `json:"jwt"`
	Refresh string `json:"refresh,omitempty"`
	Email   string `json:"email,omitempty"`
	SavedAt string `json:"saved_at,omitempty"`
}

type AdminStore struct {
	Sessions map[string]*AdminSession `json:"sessions"`
}

func adminPath() string { return filepath.Join(configDir(), "admin.json") }

func loadAdminStore() *AdminStore {
	s := &AdminStore{Sessions: map[string]*AdminSession{}}
	if b, err := os.ReadFile(adminPath()); err == nil {
		_ = json.Unmarshal(b, s)
	}
	if s.Sessions == nil {
		s.Sessions = map[string]*AdminSession{}
	}
	return s
}

func saveAdminStore(s *AdminStore) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(adminPath(), b, 0600)
}

func adminSessionOf(api string) *AdminSession {
	return loadAdminStore().Sessions[normalizeAPI(api)]
}

func putAdminSession(api string, a *AdminSession) error {
	s := loadAdminStore()
	s.Sessions[normalizeAPI(api)] = a
	return saveAdminStore(s)
}

func dropAdminSession(api string) error {
	s := loadAdminStore()
	delete(s.Sessions, normalizeAPI(api))
	return saveAdminStore(s)
}

// ---------- 参数、请求、输出 ----------

func adminFS(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // 参数错误由我们自己报，不让 flag 把隐藏命令的用法打出去
	return fs
}

func adminQuery(kv map[string]string) string {
	v := url.Values{}
	for k, val := range kv {
		if val != "" {
			v.Set(k, val)
		}
	}
	if len(v) == 0 {
		return ""
	}
	return "?" + v.Encode()
}

func adminList(s string) []string {
	out := []string{}
	for _, x := range strings.Split(s, ",") {
		if t := strings.TrimSpace(x); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func adminPrintJSON(data []byte) {
	if len(strings.TrimSpace(string(data))) == 0 {
		printSuccess("完成（服务端未返回内容）")
		return
	}
	var v interface{}
	if json.Unmarshal(data, &v) != nil {
		fmt.Println(string(data))
		return
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
	if arr, ok := v.([]interface{}); ok {
		fmt.Println(c(fmt.Sprintf("  共 %d 条", len(arr)), cDim))
	}
}

func adminEmit(status int, data []byte) {
	if status >= 200 && status < 300 {
		adminPrintJSON(data)
		return
	}
	printError(fmt.Sprintf("HTTP %d：%s", status, errMsg(data)))
	switch status {
	case 401:
		fmt.Println(c("  会话已失效。重新保存：goosehost --sudo admin auth --jwt <access_token>", cYellow))
	case 403:
		fmt.Println(c("  该会话不是管理员，或为只读管理员（写操作被闸门拒绝）。", cYellow))
		fmt.Println(c("  也可能是误用了 gooseh- API Key —— 管理后台必须用登录会话 JWT。", cDim))
	case 429:
		fmt.Println(c("  触发限流，稍后重试。", cDim))
	}
	os.Exit(1)
}

// refreshAdminSession 用 refresh_token 换新的 access_token，成功则落盘并回 true。
func refreshAdminSession(api string, sess *AdminSession) bool {
	if sess == nil || sess.Refresh == "" {
		return false
	}
	resp, err := apiRequest("POST", api+"/auth/refresh", "", map[string]string{"refresh_token": sess.Refresh})
	if err != nil {
		return false
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return false
	}
	var m map[string]interface{}
	if json.Unmarshal(data, &m) != nil {
		return false
	}
	at := getStr(m, "access_token")
	if at == "" {
		return false
	}
	sess.JWT = at
	if rt := getStr(m, "refresh_token"); rt != "" {
		sess.Refresh = rt
	}
	_ = putAdminSession(api, sess)
	printInfo("管理员会话已自动续期")
	return true
}

// adminDo 统一发请求；401 且存了 refresh_token 时自动续期并重试一次。
func adminDo(method, api, path string, body interface{}, sess *AdminSession, canRefresh bool) (int, []byte) {
	resp, err := apiRequest(method, api+path, sess.JWT, body)
	if err != nil {
		printError("请求错误: " + err.Error())
		os.Exit(1)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode == 401 && canRefresh && refreshAdminSession(api, sess) {
		return adminDo(method, api, path, body, sess, false)
	}
	return resp.StatusCode, data
}

func adminGet(api, path string, sess *AdminSession) {
	st, d := adminDo("GET", api, path, nil, sess, true)
	adminEmit(st, d)
}

func adminPost(api, path string, body interface{}, sess *AdminSession) {
	st, d := adminDo("POST", api, path, body, sess, true)
	adminEmit(st, d)
}

func adminDelete(api, path string, sess *AdminSession) {
	st, d := adminDo("DELETE", api, path, nil, sess, true)
	adminEmit(st, d)
}

// ---------- 凭证与提示 ----------

func adminAuthHint() {
	fmt.Println(c("  获取：浏览器登录后台 → DevTools → Application → Local Storage →", cDim))
	fmt.Println(c("    sb-<项目 ref>-auth-token 里的 access_token / refresh_token", cDim))
	fmt.Println(c("  保存：goosehost --sudo admin auth --jwt <access_token> --refresh <refresh_token>", cYellow))
	fmt.Println(c("  临时：GOOSEHOST_ADMIN_JWT=<access_token> goosehost --sudo admin stats", cDim))
}

func requireAdminSession(api string) *AdminSession {
	if s := adminSessionOf(api); s != nil && s.JWT != "" {
		return s
	}
	// 一次性环境变量：不落盘，适合 CI / 临时排障
	if t := strings.TrimSpace(os.Getenv("GOOSEHOST_ADMIN_JWT")); t != "" {
		return &AdminSession{
			JWT:     t,
			Refresh: strings.TrimSpace(os.Getenv("GOOSEHOST_ADMIN_REFRESH")),
		}
	}
	printError("实例 " + currentName() + " 尚未配置管理员会话 JWT")
	adminAuthHint()
	os.Exit(1)
	return nil
}

func printAdminBanner() {
	fmt.Println()
	fmt.Println(c("GooseHost 管理后台  ·  "+profileLabel(), cBold+cYellow))
	fmt.Println(c("  凭证：管理员 Supabase 会话 JWT（与 gooseh- API Key 完全分离）", cDim))
	fmt.Println(c("  权限边界在服务端：requireAdmin / 只读闸门 / 危险操作二次确认", cDim))
	fmt.Println()
}

func adminConfirm(desc string, force bool) bool {
	if force {
		return true
	}
	printWarning(desc + "（不可恢复）")
	fmt.Print("输入 yes 确认: ")
	return strings.ToLower(readLine()) == "yes"
}

func adminNeed(rest []string, usage string) string {
	if len(rest) < 1 || strings.TrimSpace(rest[0]) == "" {
		printError("用法: " + usage)
		os.Exit(1)
	}
	return strings.TrimSpace(rest[0])
}

func adminArg(fs *flag.FlagSet, usage string) string {
	if fs.NArg() < 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		printError("用法: " + usage)
		os.Exit(1)
	}
	return strings.TrimSpace(fs.Arg(0))
}

// ---------- 隐藏帮助（只在 --sudo admin help 时出现）----------

func adminHelp() {
	fmt.Println()
	fmt.Println(c("GooseHost 管理后台（隐藏入口）", cBold+cCyan))
	fmt.Println(c("触发: goosehost --sudo admin <命令>   或   GOOSEHOST_SUDO=1 goosehost admin <命令>", cYellow))
	fmt.Println()
	fmt.Println(c("会话:", cBold))
	fmt.Println("  auth --jwt <access_token> [--refresh <refresh_token>]   保存管理员会话")
	fmt.Println("  logout                                                 清除本实例会话")
	fmt.Println("  whoami                                                 查看会话账号与权限")
	fmt.Println()
	fmt.Println(c("查看:", cBold))
	fmt.Println("  stats                                  概览统计")
	fmt.Println("  users [--q] [--page] [--limit] [--sort] [--dir]")
	fmt.Println("  user <uid>                             用户详情")
	fmt.Println("  sites [--q] [--type] [--owner] [--page] [--limit] [--order] [--dir]")
	fmt.Println("  site <slug>                            站点详情")
	fmt.Println("  coins [--user <uid>]                   鹅币流水")
	fmt.Println("  block-rules [--q] [--kind] [--page] [--size]   block-hits")
	fmt.Println("  play-stats | play-posts | play-comments | play-post <id>")
	fmt.Println()
	fmt.Println(c("写操作（均需二次确认，--force 跳过）:", cBold))
	fmt.Println("  coin-adjust --user <uid> --delta <整数> [--note <说明>]")
	fmt.Println("  coin-config --kb <正整数>              每 1 鹅币给的 KB")
	fmt.Println("  ban <uid> [--duration <时长>] | unban <uid>")
	fmt.Println("  batch-users --action ban|unban|delete --ids <uid,uid> [--duration]")
	fmt.Println("  batch-sites --names <slug,slug>")
	fmt.Println("  delete-user <uid>                      delete-site <slug>")
	fmt.Println("  announcement --text <内容> | --clear")
	fmt.Println("  block-add --kind <ip|cidr|email_domain> --value <值> [--mode block|observe] [--note]")
	fmt.Println("  block-remove <id>                      block-refresh")
	fmt.Println("  cleanup-orphans [--execute] [--owner <uid>]   默认 dryRun 预览")
	fmt.Println("  sync-emails")
	fmt.Println("  delete-post <id>                       delete-comment <id>")
	fmt.Println()
	fmt.Println(c("逃生舱:", cBold))
	fmt.Println("  raw <GET|POST|DELETE> </api/admin/...> [--body '<json>']")
	fmt.Println()
	fmt.Println(c("全局参数 --profile / --api 照常可用；会话按实例地址分开保存。", cDim))
	fmt.Println(c("写操作最终由后端判定角色，只读管理员一律 403。", cDim))
	fmt.Println()
}

// ---------- auth / logout ----------

func cmdAdminAuth(rest []string, api string) {
	fs := adminFS("auth")
	jwt := fs.String("jwt", "", "access_token")
	rf := fs.String("refresh", "", "refresh_token")
	_ = fs.Parse(rest)
	if strings.TrimSpace(*jwt) == "" {
		printError("--jwt 是必需的")
		adminAuthHint()
		os.Exit(1)
	}
	t := strings.TrimSpace(*jwt)
	if !strings.HasPrefix(t, "eyJ") {
		printWarning("这个值不像 Supabase JWT（通常以 eyJ 开头），仍尝试校验")
	}
	sess := &AdminSession{
		JWT:     t,
		Refresh: strings.TrimSpace(*rf),
		SavedAt: time.Now().Format(time.RFC3339),
	}
	st, d := adminDo("GET", api, "/api/me", nil, sess, false)
	if st != 200 {
		printError("会话校验失败: " + errMsg(d))
		adminAuthHint()
		os.Exit(1)
	}
	var u map[string]interface{}
	_ = json.Unmarshal(d, &u)
	sess.Email = getStr(u, "email")
	if err := putAdminSession(api, sess); err != nil {
		printError("保存会话失败: " + err.Error())
		os.Exit(1)
	}
	printSuccess("管理员会话已保存到实例 " + currentName())
	if sess.Email != "" {
		fmt.Println("  账号: " + c(sess.Email, cYellow))
	}
	if sess.Refresh != "" {
		fmt.Println(c("  已保存 refresh_token，access_token 过期时自动续期", cDim))
	}
	st2, _ := adminDo("GET", api, "/api/admin/stats", nil, sess, false)
	if st2 == 200 {
		printInfo("该会话具备后台读权限；写权限以后端校验为准")
	} else if st2 == 403 {
		printWarning("该会话不是管理员账号，管理命令会被后端拒绝")
	}
}

func cmdAdminLogout(api string) {
	if err := dropAdminSession(api); err != nil {
		printError("清除失败: " + err.Error())
		os.Exit(1)
	}
	printSuccess("已清除实例 " + currentName() + " 的管理员会话（其他实例不受影响）")
}

// ---------- 主分发 ----------

func cmdAdmin(args []string, api string) {
	if len(args) == 0 {
		adminHelp()
		return
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "help", "--help", "-h":
		adminHelp()
		return
	case "auth":
		cmdAdminAuth(rest, api)
		return
	case "logout":
		cmdAdminLogout(api)
		return
	}

	printAdminBanner()
	sess := requireAdminSession(api)

	switch sub {
	case "whoami":
		adminGet(api, "/api/me", sess)
		st, _ := adminDo("GET", api, "/api/admin/stats", nil, sess, true)
		if st == 200 {
			printInfo("后台读权限: 有（写权限以后端为准）")
		} else {
			printWarning(fmt.Sprintf("后台读权限: 无（stats HTTP %d）", st))
		}

	case "stats":
		adminGet(api, "/api/admin/stats", sess)

	case "users":
		fs := adminFS("users")
		q := fs.String("q", "", "搜索")
		page := fs.String("page", "", "页码")
		limit := fs.String("limit", "", "每页")
		sort := fs.String("sort", "", "排序字段")
		dir := fs.String("dir", "", "asc|desc")
		_ = fs.Parse(rest)
		adminGet(api, "/api/admin/users"+adminQuery(map[string]string{
			"q": *q, "page": *page, "limit": *limit, "sort": *sort, "dir": *dir,
		}), sess)

	case "user":
		uid := adminNeed(rest, "--sudo admin user <uid>")
		adminGet(api, "/api/admin/users/"+url.PathEscape(uid), sess)

	case "sites":
		fs := adminFS("sites")
		q := fs.String("q", "", "搜索")
		page := fs.String("page", "", "页码")
		limit := fs.String("limit", "", "每页")
		typ := fs.String("type", "", "html|md|project")
		owner := fs.String("owner", "", "所有者 UID")
		order := fs.String("order", "", "排序字段")
		dir := fs.String("dir", "", "asc|desc")
		_ = fs.Parse(rest)
		adminGet(api, "/api/admin/sites"+adminQuery(map[string]string{
			"q": *q, "page": *page, "limit": *limit, "type": *typ,
			"ownerId": *owner, "order": *order, "dir": *dir,
		}), sess)

	case "site":
		slug := adminNeed(rest, "--sudo admin site <slug>")
		adminGet(api, "/api/admin/site/"+url.PathEscape(slug), sess)

	case "coins":
		fs := adminFS("coins")
		uid := fs.String("user", "", "用户 UID")
		_ = fs.Parse(rest)
		adminGet(api, "/api/admin/coins"+adminQuery(map[string]string{"user_id": *uid}), sess)

	case "coin-adjust":
		fs := adminFS("coin-adjust")
		uid := fs.String("user", "", "用户 UID")
		delta := fs.String("delta", "", "增减额（可负）")
		note := fs.String("note", "", "备注")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		n, err := strconv.Atoi(strings.TrimSpace(*delta))
		if *uid == "" || err != nil || n == 0 {
			printError("用法: --sudo admin coin-adjust --user <uid> --delta <非零整数> [--note <说明>]")
			os.Exit(1)
		}
		if !adminConfirm(fmt.Sprintf("给用户 %s 调账 %+d 鹅币", *uid, n), *force) {
			printWarning("已取消")
			return
		}
		adminPost(api, "/api/admin/coins/adjust", map[string]interface{}{
			"user_id": *uid, "delta": n, "note": *note,
		}, sess)

	case "coin-config":
		fs := adminFS("coin-config")
		kb := fs.String("kb", "", "每 1 鹅币给的 KB")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		n, err := strconv.Atoi(strings.TrimSpace(*kb))
		if err != nil || n <= 0 {
			printError("用法: --sudo admin coin-config --kb <正整数>")
			os.Exit(1)
		}
		if !adminConfirm(fmt.Sprintf("把每 1 鹅币的额度改为 %d KB", n), *force) {
			printWarning("已取消")
			return
		}
		adminPost(api, "/api/admin/coins/config", map[string]interface{}{"kb_per_coin": n}, sess)

	case "ban", "unban":
		fs := adminFS(sub)
		dur := fs.String("duration", "", "封禁时长")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		uid := adminArg(fs, "--sudo admin "+sub+" <uid> [--duration <时长>]")
		action := "ban"
		if sub == "unban" {
			action = "unban"
		}
		if !adminConfirm(fmt.Sprintf("%s 用户 %s", action, uid), *force) {
			printWarning("已取消")
			return
		}
		body := map[string]interface{}{"userId": uid, "action": action}
		if *dur != "" {
			body["duration"] = *dur
		}
		adminPost(api, "/api/admin/ban-user", body, sess)

	case "batch-users":
		fs := adminFS("batch-users")
		action := fs.String("action", "", "ban|unban|delete")
		ids := fs.String("ids", "", "逗号分隔的 UID")
		dur := fs.String("duration", "", "封禁时长")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		list := adminList(*ids)
		if *action == "" || len(list) == 0 {
			printError("用法: --sudo admin batch-users --action ban|unban|delete --ids <uid,uid> [--duration <时长>]")
			os.Exit(1)
		}
		if !adminConfirm(fmt.Sprintf("批量 %s %d 个用户", *action, len(list)), *force) {
			printWarning("已取消")
			return
		}
		body := map[string]interface{}{"action": *action, "userIds": list}
		if *dur != "" {
			body["duration"] = *dur
		}
		adminPost(api, "/api/admin/batch-users", body, sess)

	case "batch-sites":
		fs := adminFS("batch-sites")
		names := fs.String("names", "", "逗号分隔的站点名")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		list := adminList(*names)
		if len(list) == 0 {
			printError("用法: --sudo admin batch-sites --names <slug,slug>")
			os.Exit(1)
		}
		if !adminConfirm(fmt.Sprintf("批量删除 %d 个站点", len(list)), *force) {
			printWarning("已取消")
			return
		}
		adminPost(api, "/api/admin/batch-sites", map[string]interface{}{"siteNames": list}, sess)

	case "delete-user":
		fs := adminFS("delete-user")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		uid := adminArg(fs, "--sudo admin delete-user <uid> [--force]")
		if !adminConfirm("删除用户 "+uid+" 及其名下全部站点", *force) {
			printWarning("已取消")
			return
		}
		adminDelete(api, "/api/admin/user/"+url.PathEscape(uid), sess)

	case "delete-site":
		fs := adminFS("delete-site")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		slug := adminArg(fs, "--sudo admin delete-site <slug> [--force]")
		if !adminConfirm("删除站点 "+slug, *force) {
			printWarning("已取消")
			return
		}
		adminPost(api, "/api/admin/delete-site", map[string]interface{}{"siteName": slug}, sess)

	case "announcement":
		fs := adminFS("announcement")
		text := fs.String("text", "", "公告内容")
		clear := fs.Bool("clear", false, "清除当前公告")
		_ = fs.Parse(rest)
		if *clear {
			adminPost(api, "/api/admin/announcement", map[string]interface{}{"action": "clear"}, sess)
			return
		}
		if strings.TrimSpace(*text) == "" {
			printError("用法: --sudo admin announcement --text <内容> | --clear")
			os.Exit(1)
		}
		adminPost(api, "/api/admin/announcement", map[string]interface{}{
			"action": "set", "content": *text,
		}, sess)

	case "block-rules":
		fs := adminFS("block-rules")
		q := fs.String("q", "", "搜索")
		kind := fs.String("kind", "", "类型")
		page := fs.String("page", "", "页码")
		size := fs.String("size", "", "每页")
		_ = fs.Parse(rest)
		adminGet(api, "/api/admin/block-rules"+adminQuery(map[string]string{
			"q": *q, "kind": *kind, "page": *page, "size": *size,
		}), sess)

	case "block-hits":
		adminGet(api, "/api/admin/block-rules/hits", sess)

	case "block-refresh":
		adminPost(api, "/api/admin/block-rules/refresh", map[string]interface{}{}, sess)

	case "block-add":
		fs := adminFS("block-add")
		kind := fs.String("kind", "", "ip|cidr|email")
		value := fs.String("value", "", "规则值")
		mode := fs.String("mode", "", "模式")
		note := fs.String("note", "", "备注")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		if *kind == "" || *value == "" ||
			(*kind != "ip" && *kind != "cidr" && *kind != "email_domain") {
			printError("用法: --sudo admin block-add --kind <ip|cidr|email_domain> --value <值> [--mode] [--note]")
			os.Exit(1)
		}
		if !adminConfirm(fmt.Sprintf("新增封锁规则 %s=%s", *kind, *value), *force) {
			printWarning("已取消")
			return
		}
		body := map[string]interface{}{"kind": *kind, "value": *value}
		if *mode != "" {
			body["mode"] = *mode
		}
		if *note != "" {
			body["note"] = *note
		}
		adminPost(api, "/api/admin/block-rules", body, sess)

	case "block-remove":
		fs := adminFS("block-remove")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		id := adminArg(fs, "--sudo admin block-remove <id> [--force]")
		if !adminConfirm("删除封锁规则 #"+id, *force) {
			printWarning("已取消")
			return
		}
		adminDelete(api, "/api/admin/block-rules/"+url.PathEscape(id), sess)

	case "cleanup-orphans":
		fs := adminFS("cleanup-orphans")
		execute := fs.Bool("execute", false, "真正执行（默认只预览）")
		owner := fs.String("owner", "", "只清指定用户 UID")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		body := map[string]interface{}{"dryRun": !*execute}
		if *owner != "" {
			body["ownerId"] = *owner
		}
		if !*execute {
			printInfo("预览模式（dryRun）：只列出孤儿文件，不删除")
		} else {
			scope := "全量"
			if *owner != "" {
				scope = "用户 " + *owner
			}
			if !adminConfirm("执行孤儿文件清理（"+scope+"）", *force) {
				printWarning("已取消")
				return
			}
		}
		adminPost(api, "/api/admin/cleanup-orphans", body, sess)

	case "sync-emails":
		adminPost(api, "/api/admin/sync-emails", map[string]interface{}{}, sess)

	case "play-stats":
		adminGet(api, "/api/admin/play/stats", sess)

	case "play-posts":
		fs := adminFS("play-posts")
		q := fs.String("q", "", "搜索")
		kind := fs.String("kind", "", "site|text")
		page := fs.String("page", "", "页码")
		limit := fs.String("limit", "", "每页")
		_ = fs.Parse(rest)
		adminGet(api, "/api/admin/play/posts"+adminQuery(map[string]string{
			"q": *q, "kind": *kind, "page": *page, "limit": *limit,
		}), sess)

	case "play-comments":
		fs := adminFS("play-comments")
		q := fs.String("q", "", "搜索")
		post := fs.String("post", "", "帖子 ID")
		page := fs.String("page", "", "页码")
		limit := fs.String("limit", "", "每页")
		_ = fs.Parse(rest)
		adminGet(api, "/api/admin/play/comments"+adminQuery(map[string]string{
			"q": *q, "post_id": *post, "page": *page, "limit": *limit,
		}), sess)

	case "play-post":
		id := adminNeed(rest, "--sudo admin play-post <id>")
		adminGet(api, "/api/admin/play/post/"+url.PathEscape(id), sess)

	case "delete-post":
		fs := adminFS("delete-post")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		id := adminArg(fs, "--sudo admin delete-post <id> [--force]")
		if !adminConfirm("删除广场帖子 "+id, *force) {
			printWarning("已取消")
			return
		}
		adminDelete(api, "/api/admin/play/post/"+url.PathEscape(id), sess)

	case "delete-comment":
		fs := adminFS("delete-comment")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		id := adminArg(fs, "--sudo admin delete-comment <id> [--force]")
		if !adminConfirm("删除广场评论 "+id, *force) {
			printWarning("已取消")
			return
		}
		adminDelete(api, "/api/admin/play/comment/"+url.PathEscape(id), sess)

	case "raw":
		fs := adminFS("raw")
		bodyStr := fs.String("body", "", "JSON 请求体")
		force := fs.Bool("force", false, "跳过确认")
		_ = fs.Parse(rest)
		if fs.NArg() < 2 {
			printError("用法: --sudo admin raw <GET|POST|DELETE> </api/admin/...> [--body '<json>']")
			os.Exit(1)
		}
		method := strings.ToUpper(fs.Arg(0))
		path := fs.Arg(1)
		if method != "GET" && method != "POST" && method != "DELETE" {
			printError("raw 只支持 GET / POST / DELETE")
			os.Exit(1)
		}
		if !strings.HasPrefix(path, "/api/admin/") {
			printError("raw 只允许 /api/admin/ 开头的路径")
			os.Exit(1)
		}
		var payload interface{}
		if strings.TrimSpace(*bodyStr) != "" {
			if json.Unmarshal([]byte(*bodyStr), &payload) != nil {
				printError("--body 不是合法 JSON")
				os.Exit(1)
			}
		}
		if method != "GET" && !adminConfirm(method+" "+path, *force) {
			printWarning("已取消")
			return
		}
		st, d := adminDo(method, api, path, payload, sess, true)
		adminEmit(st, d)

	default:
		printError("未知管理命令: " + sub)
		fmt.Println(c("  用 goosehost --sudo admin help 查看可用命令", cDim))
		os.Exit(1)
	}
}
