import { useEffect, useState } from 'react'
import { AlertTriangle, Plus, Trash2 } from 'lucide-react'
import type { CcAction, DynamicStrength, HtmlProtectMode, RouteConfig } from '@/types/api'
import { useI18n } from '@/lib/i18n'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'

export type GateKind = 'captcha' | 'auth' | 'dynamic' | 'cc'

interface GateQuickDialogProps {
  site: RouteConfig | null
  gate: GateKind | null
  onClose: () => void
  onSave: (updated: RouteConfig, gateLabel: string) => Promise<void>
}

const GATE_META: Record<
  GateKind,
  { titleEn: string; titleZh: string; descEn: string; descZh: string }
> = {
  captcha: {
    titleEn: 'CAPTCHA',
    titleZh: '人机验证设置',
    descEn:
      'Require a browser proof-of-work challenge before access to stop headless bots',
    descZh: '访问站点前完成浏览器工作量证明质询，自动阻断无头脚本',
  },
  auth: {
    titleEn: 'Authentication',
    titleZh: '身份认证门禁',
    descEn:
      'Require username and password verification before forwarding to upstream services',
    descZh: '转发至上游前校验账号密码，适合保护管理后台或测试环境',
  },
  dynamic: {
    titleEn: 'Dynamic Protection',
    titleZh: '动态防护混淆',
    descEn:
      'Polymorphic AST-level JS & HTML obfuscation (zero-eval, CSP & ESM safe, gzip/br supported)',
    descZh: '纯 Rust Oxc AST 级多态混淆（无 eval 兼容严格 CSP 与 ESM，自动解压重压）',
  },
  cc: {
    titleEn: 'Rate Limiting',
    titleZh: '站点 CC 频率限制',
    descEn:
      'Track per-IP request rates over a sliding window and enforce actions when limits are exceeded',
    descZh: '统计单 IP 在时间窗口内的请求次数，超限时自动触发防御动作',
  },
}

const parsePaths = (raw: string) =>
  raw
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean)

export function GateQuickDialog({
  site,
  gate,
  onClose,
  onSave,
}: GateQuickDialogProps) {
  const { t } = useI18n()
  const [draft, setDraft] = useState<RouteConfig | null>(null)
  const [pathsText, setPathsText] = useState('')
  const [excludePathsText, setExcludePathsText] = useState('')
  const [newUser, setNewUser] = useState('')
  const [newPass, setNewPass] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!site || !gate) return
    const cloned: RouteConfig = JSON.parse(JSON.stringify(site))
    setDraft(cloned)
    setError(null)
    setNewUser('')
    setNewPass('')
    if (gate === 'captcha') {
      setPathsText((cloned.captcha.paths || []).join(', '))
    } else if (gate === 'auth') {
      setPathsText((cloned.auth.exclude_paths || []).join(', '))
    } else if (gate === 'dynamic') {
      setPathsText((cloned.dynamic_protect.paths || []).join(', '))
      setExcludePathsText((cloned.dynamic_protect.exclude_paths || []).join(', '))
    } else {
      setPathsText('')
      setExcludePathsText('')
    }
  }, [site, gate])

  if (!draft || !gate) return null
  const metaEntry = GATE_META[gate]
  const meta = {
    title: t(metaEntry.titleEn, metaEntry.titleZh),
    desc: t(metaEntry.descEn, metaEntry.descZh),
  }

  const handleAddAuthUser = () => {
    const u = newUser.trim()
    const p = newPass.trim()
    if (!u || !p) {
      setError(t('Enter a username and password', '请输入用户名和密码'))
      return
    }
    setError(null)
    setDraft((prev) =>
      prev
        ? {
            ...prev,
            auth: {
              ...prev.auth,
              users: [
                ...prev.auth.users.filter((x) => x.username !== u),
                { username: u, password_hash: p },
              ],
            },
          }
        : prev
    )
    setNewUser('')
    setNewPass('')
  }

  const handleSubmit = async () => {
    const next: RouteConfig = JSON.parse(JSON.stringify(draft))
    if (gate === 'captcha') {
      next.captcha.paths = parsePaths(pathsText)
    } else if (gate === 'auth') {
      next.auth.exclude_paths = parsePaths(pathsText)
      if (next.auth.enabled && next.auth.users.length === 0) {
        setError(
          t(
            'Add at least one authorized account before enabling authentication',
            '请先至少添加一个允许登录的账号，再开启身份认证'
          )
        )
        return
      }
    } else if (gate === 'dynamic') {
      next.dynamic_protect.paths = parsePaths(pathsText)
      next.dynamic_protect.exclude_paths = parsePaths(excludePathsText)
      if (!next.dynamic_protect.strength) {
        next.dynamic_protect.strength = 'standard'
      }
      if (!next.dynamic_protect.html_mode) {
        next.dynamic_protect.html_mode = 'entity'
      }
    }

    setSaving(true)
    setError(null)
    try {
      await onSave(next, meta.title)
      onClose()
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : t('Failed to save settings', '保存失败')
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={Boolean(site && gate)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className='sm:max-w-lg'>
        <DialogHeader>
          <DialogTitle>
            {meta.title} · {draft.name}
          </DialogTitle>
          <DialogDescription>{meta.desc}</DialogDescription>
        </DialogHeader>

        <div className='space-y-4'>
          {/* CAPTCHA */}
          {gate === 'captcha' && (
            <>
              <div className='flex items-center justify-between rounded-lg border p-3.5'>
                <div>
                  <div className='text-sm font-medium'>
                    {t('Enable CAPTCHA', '开启人机验证')}
                  </div>
                  <div className='text-xs text-muted-foreground'>
                    {t(
                      'Present a challenge on first visit; verified visitors bypass it until the token expires',
                      '首次访问弹出验证页，通过后在有效期内免验证'
                    )}
                  </div>
                </div>
                <Switch
                  checked={draft.captcha.enabled}
                  onCheckedChange={(v) =>
                    setDraft({
                      ...draft,
                      captcha: { ...draft.captcha, enabled: v },
                    })
                  }
                />
              </div>

              <div className='grid gap-2'>
                <Label>{t('Challenge Difficulty', '验证难度')}</Label>
                <div className='grid grid-cols-3 gap-2'>
                  {[
                    {
                      bits: 10,
                      label: t('Light (10-bit)', '轻量 10bit'),
                      hint: '~5ms',
                    },
                    {
                      bits: 12,
                      label: t('Standard (12-bit)', '标准 12bit'),
                      hint: '~20ms',
                    },
                    {
                      bits: 15,
                      label: t('High (15-bit)', '高强 15bit'),
                      hint: '~150ms',
                    },
                  ].map((opt) => (
                    <button
                      key={opt.bits}
                      type='button'
                      onClick={() =>
                        setDraft({
                          ...draft,
                          captcha: { ...draft.captcha, difficulty: opt.bits },
                        })
                      }
                      className={`rounded-md border p-2.5 text-left transition-colors ${
                        draft.captcha.difficulty === opt.bits
                          ? 'border-primary bg-muted font-medium'
                          : 'border-border hover:bg-muted/40'
                      }`}
                    >
                      <div className='text-xs font-medium'>{opt.label}</div>
                      <div className='text-[11px] text-muted-foreground'>
                        {opt.hint}
                      </div>
                    </button>
                  ))}
                </div>
              </div>

              <div className='grid gap-3 sm:grid-cols-2'>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>
                    {t('Pass TTL (s)', '放行有效期 (秒)')}
                  </Label>
                  <Input
                    type='number'
                    min={60}
                    value={draft.captcha.ttl_secs}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        captcha: {
                          ...draft.captcha,
                          ttl_secs: Number(e.target.value) || 3600,
                        },
                      })
                    }
                  />
                </div>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>
                    {t(
                      'Target Paths (blank for entire site)',
                      '生效路径（留空全站）'
                    )}
                  </Label>
                  <Input
                    value={pathsText}
                    onChange={(e) => setPathsText(e.target.value)}
                    placeholder='/login, /api/submit'
                    className='font-mono text-xs'
                  />
                </div>
              </div>
            </>
          )}

          {/* AUTH */}
          {gate === 'auth' && (
            <>
              <div className='flex items-center justify-between rounded-lg border p-3.5'>
                <div>
                  <div className='text-sm font-medium'>
                    {t('Enable Authentication', '开启身份认证门禁')}
                  </div>
                  <div className='text-xs text-muted-foreground'>
                    {t(
                      'Redirect unauthenticated visitors to the NanoWAF login page',
                      '未登录访问者将先被引导至 NanoWAF 认证页'
                    )}
                  </div>
                </div>
                <Switch
                  checked={draft.auth.enabled}
                  onCheckedChange={(v) =>
                    setDraft({ ...draft, auth: { ...draft.auth, enabled: v } })
                  }
                />
              </div>

              {draft.auth.enabled && draft.auth.users.length === 0 && (
                <Alert variant='destructive'>
                  <AlertTriangle className='size-4' />
                  <AlertDescription>
                    {t(
                      'No authorized accounts configured. Add at least one username and password below.',
                      '当前尚未配置任何登录账号，请先在下方添加至少一个用户名和密码。'
                    )}
                  </AlertDescription>
                </Alert>
              )}

              <div className='grid gap-3 sm:grid-cols-2'>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>
                    {t('Login Page Title', '登录页标题')}
                  </Label>
                  <Input
                    value={draft.auth.title}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        auth: { ...draft.auth, title: e.target.value },
                      })
                    }
                  />
                </div>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>
                    {t('Excluded Paths', '免认证排除路径')}
                  </Label>
                  <Input
                    value={pathsText}
                    onChange={(e) => setPathsText(e.target.value)}
                    placeholder='/healthz, /public'
                    className='font-mono text-xs'
                  />
                </div>
              </div>

              <div className='space-y-2 rounded-lg border bg-muted/20 p-3'>
                <Label className='text-xs'>
                  {t(
                    `Authorized Accounts (${draft.auth.users.length})`,
                    `授权账号列表 (${draft.auth.users.length})`
                  )}
                </Label>
                <div className='flex gap-2'>
                  <Input
                    value={newUser}
                    onChange={(e) => setNewUser(e.target.value)}
                    placeholder={t('Username', '用户名')}
                    className='h-8 text-xs'
                  />
                  <Input
                    type='password'
                    value={newPass}
                    onChange={(e) => setNewPass(e.target.value)}
                    placeholder={t('Password', '密码')}
                    className='h-8 text-xs'
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault()
                        handleAddAuthUser()
                      }
                    }}
                  />
                  <Button
                    type='button'
                    variant='outline'
                    size='sm'
                    className='h-8 shrink-0 text-xs'
                    onClick={handleAddAuthUser}
                  >
                    <Plus className='size-3.5' />
                    {t('Add', '添加')}
                  </Button>
                </div>

                {draft.auth.users.length > 0 && (
                  <div className='max-h-36 space-y-1.5 overflow-y-auto pt-1'>
                    {draft.auth.users.map((u) => (
                      <div
                        key={u.username}
                        className='flex items-center justify-between rounded-md border bg-card px-2.5 py-1.5 text-xs'
                      >
                        <span className='font-mono'>
                          {u.username}{' '}
                          <span className='font-sans text-muted-foreground'>
                            (
                            {u.password_hash
                              ? t('new password set', '已设新密码')
                              : t('existing password', '保留原密码')}
                            )
                          </span>
                        </span>
                        <Button
                          type='button'
                          variant='ghost'
                          size='icon'
                          className='size-6 text-muted-foreground hover:text-destructive'
                          onClick={() =>
                            setDraft({
                              ...draft,
                              auth: {
                                ...draft.auth,
                                users: draft.auth.users.filter(
                                  (x) => x.username !== u.username
                                ),
                              },
                            })
                          }
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}

          {/* DYNAMIC */}
          {gate === 'dynamic' && (
            <>
              <div className='flex items-center justify-between rounded-lg border p-3.5'>
                <div>
                  <div className='text-sm font-medium'>
                    {t('Enable Dynamic Protection', '开启动态防护')}
                  </div>
                  <div className='text-xs text-muted-foreground'>
                    {t(
                      'AST-level per-request polymorphic obfuscation with rotating RC4 string vault',
                      '每次请求触发独立随机密钥与 Oxc AST 多态变形，彻底破坏静态指纹与逆向'
                    )}
                  </div>
                </div>
                <Switch
                  checked={draft.dynamic_protect.enabled}
                  onCheckedChange={(v) =>
                    setDraft({
                      ...draft,
                      dynamic_protect: {
                        ...draft.dynamic_protect,
                        enabled: v,
                      },
                    })
                  }
                />
              </div>

              <div className='grid gap-2'>
                <Label>{t('Obfuscation Strength', '混淆强度')}</Label>
                <div className='grid grid-cols-2 gap-2 sm:grid-cols-4'>
                  {(
                    [
                      {
                        val: 'light' as DynamicStrength,
                        label: t('Light', '轻量'),
                        hint: t('Dual-Cipher Vault + MBA', '双层密池 + 表达式'),
                      },
                      {
                        val: 'standard' as DynamicStrength,
                        label: t('Standard', '标准'),
                        hint: t('+ Mangling + Proxies', '+ 语义混淆 + 算子代理'),
                      },
                      {
                        val: 'aggressive' as DynamicStrength,
                        label: t('Aggressive', '高强'),
                        hint: t('+ Branching CFF + Seeds', '+ 动态状态机 + 种子MBA'),
                      },
                      {
                        val: 'extreme' as DynamicStrength,
                        label: t('Extreme', '极限 (最强)'),
                        hint: t('Full CFG Web + Bitwise MBA', '全分支平坦化 + 变量MBA'),
                      },
                    ] as const
                  ).map((opt) => {
                    const active =
                      (draft.dynamic_protect.strength ?? 'standard') === opt.val
                    return (
                      <button
                        key={opt.val}
                        type='button'
                        onClick={() =>
                          setDraft({
                            ...draft,
                            dynamic_protect: {
                              ...draft.dynamic_protect,
                              strength: opt.val,
                            },
                          })
                        }
                        className={`rounded-md border p-2.5 text-left transition-colors ${
                          active
                            ? 'border-primary bg-muted font-medium'
                            : 'border-border hover:bg-muted/40'
                        }`}
                      >
                        <div className='text-xs font-medium'>{opt.label}</div>
                        <div className='text-[11px] text-muted-foreground'>
                          {opt.hint}
                        </div>
                      </button>
                    )
                  })}
                </div>
              </div>

              {draft.dynamic_protect.protect_html && (
                <div className='grid gap-2'>
                  <Label>{t('HTML Protection Mode', 'HTML 保护模式')}</Label>
                  <div className='grid grid-cols-2 gap-2'>
                    {(
                      [
                        {
                          val: 'entity' as HtmlProtectMode,
                          label: t('Entity & Inline AST', '实体随机化 (兼容 SSR/SEO)'),
                          hint: t(
                            'Zero flicker, strict CSP & SSR hydration safe',
                            '零闪烁，兼容严格 CSP 与 React/Vue SSR'
                          ),
                        },
                        {
                          val: 'shell' as HtmlProtectMode,
                          label: t('Encrypted Vault Shell', '全页密文壳 (抗静态爬)'),
                          hint: t(
                            'Zero plaintext HTML on wire, scattered shards + AST bootloader',
                            '源码全加密分片 + AST 混淆引导器 + 防 Hook 解密'
                          ),
                        },
                      ] as const
                    ).map((opt) => {
                      const active =
                        (draft.dynamic_protect.html_mode ?? 'entity') === opt.val
                      return (
                        <button
                          key={opt.val}
                          type='button'
                          onClick={() =>
                            setDraft({
                              ...draft,
                              dynamic_protect: {
                                ...draft.dynamic_protect,
                                html_mode: opt.val,
                              },
                            })
                          }
                          className={`rounded-md border p-2.5 text-left transition-colors ${
                            active
                              ? 'border-primary bg-muted font-medium'
                              : 'border-border hover:bg-muted/40'
                          }`}
                        >
                          <div className='text-xs font-medium'>{opt.label}</div>
                          <div className='text-[11px] text-muted-foreground'>
                            {opt.hint}
                          </div>
                        </button>
                      )
                    })}
                  </div>
                </div>
              )}

              <div className='space-y-2'>
                <div className='flex items-center justify-between rounded-lg border p-3'>
                  <div>
                    <div className='text-sm'>
                      {t('HTML Obfuscation', 'HTML 动态混淆')}
                    </div>
                    <div className='text-[11px] text-muted-foreground'>
                      {t(
                        'Inline <script> AST obfuscation + entity randomization (SSR & CSP safe)',
                        '内联脚本 AST 混淆 + 文本/属性实体随机化（兼容 React/Vue SSR 与 CSP）'
                      )}
                    </div>
                  </div>
                  <Switch
                    checked={draft.dynamic_protect.protect_html}
                    onCheckedChange={(v) =>
                      setDraft({
                        ...draft,
                        dynamic_protect: {
                          ...draft.dynamic_protect,
                          protect_html: v,
                        },
                      })
                    }
                  />
                </div>
                <div className='flex items-center justify-between rounded-lg border p-3'>
                  <div>
                    <div className='text-sm'>
                      {t('JS Obfuscation', 'JS 动态混淆')}
                    </div>
                    <div className='text-[11px] text-muted-foreground'>
                      {t(
                        'Full ES2024 & ESM AST obfuscation with zero eval() and gzip/br support',
                        '完整 ES2024 / ESM AST 混淆，零 eval 兼容严格 CSP 与 gzip/br 压缩'
                      )}
                    </div>
                  </div>
                  <Switch
                    checked={draft.dynamic_protect.protect_js}
                    onCheckedChange={(v) =>
                      setDraft({
                        ...draft,
                        dynamic_protect: {
                          ...draft.dynamic_protect,
                          protect_js: v,
                        },
                      })
                    }
                  />
                </div>
                <div className='flex items-center justify-between rounded-lg border p-3'>
                  <div>
                    <div className='text-sm'>
                      {t('Anti-Debug & Key-Bound Anti-Beautify', '反调试与密钥绑定防格式化')}
                    </div>
                    <div className='text-[11px] text-muted-foreground'>
                      {t(
                        'Cryptographic FNV-1a key binding + anti-DevTools & anti-webdriver/hook guards',
                        '代码格式化直接导致密钥静默失真 + 无 eval 反调试与反 WebDriver/Hook'
                      )}
                    </div>
                  </div>
                  <Switch
                    checked={Boolean(draft.dynamic_protect.anti_debug)}
                    onCheckedChange={(v) =>
                      setDraft({
                        ...draft,
                        dynamic_protect: {
                          ...draft.dynamic_protect,
                          anti_debug: v,
                        },
                      })
                    }
                  />
                </div>
              </div>

              <div className='grid gap-3 sm:grid-cols-2'>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>
                    {t(
                      'Target Paths (blank for entire site)',
                      '生效路径（留空全站）'
                    )}
                  </Label>
                  <Input
                    value={pathsText}
                    onChange={(e) => setPathsText(e.target.value)}
                    placeholder='/, /app, /assets/'
                    className='font-mono text-xs'
                  />
                </div>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>
                    {t('Excluded Paths', '排除路径（白名单）')}
                  </Label>
                  <Input
                    value={excludePathsText}
                    onChange={(e) => setExcludePathsText(e.target.value)}
                    placeholder='/vendor/, /healthz'
                    className='font-mono text-xs'
                  />
                </div>
              </div>
            </>
          )}

          {/* CC */}
          {gate === 'cc' && (
            <>
              <div className='flex items-center justify-between rounded-lg border p-3.5'>
                <div>
                  <div className='text-sm font-medium'>
                    {t('Enable Rate Limiting', '开启站点 CC 限频')}
                  </div>
                  <div className='text-xs text-muted-foreground'>
                    {t(
                      'Enforce the selected action when a single IP exceeds the request limit',
                      '单 IP 超过频次上限时自动执行下方防护动作'
                    )}
                  </div>
                </div>
                <Switch
                  checked={draft.cc.enabled}
                  onCheckedChange={(v) =>
                    setDraft({ ...draft, cc: { ...draft.cc, enabled: v } })
                  }
                />
              </div>

              <div className='grid grid-cols-2 gap-3'>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>
                    {t('Window (s)', '时间窗口 (秒)')}
                  </Label>
                  <Input
                    type='number'
                    min={1}
                    value={draft.cc.window_secs}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        cc: {
                          ...draft.cc,
                          window_secs: Number(e.target.value) || 60,
                        },
                      })
                    }
                  />
                </div>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>
                    {t('Max Requests', '最大请求数')}
                  </Label>
                  <Input
                    type='number'
                    min={1}
                    value={draft.cc.max_requests}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        cc: {
                          ...draft.cc,
                          max_requests: Number(e.target.value) || 120,
                        },
                      })
                    }
                  />
                </div>
              </div>

              <div className='grid grid-cols-2 gap-3'>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>
                    {t('Exceed Action', '超限处置动作')}
                  </Label>
                  <Select
                    value={draft.cc.action}
                    onValueChange={(v) =>
                      setDraft({
                        ...draft,
                        cc: { ...draft.cc, action: v as CcAction },
                      })
                    }
                  >
                    <SelectTrigger className='w-full'>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value='challenge'>
                        {t('CAPTCHA', '人机验证')}
                      </SelectItem>
                      <SelectItem value='block'>
                        {t('Block (429)', '硬阻断 429')}
                      </SelectItem>
                      <SelectItem value='tarpit'>
                        {t('Tarpit Delay', 'Tarpit 延迟')}
                      </SelectItem>
                      <SelectItem value='quarantine'>
                        {t('Quarantine', '临时隔离')}
                      </SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>
                    {t('Ban Duration (s)', '封禁时长 (秒)')}
                  </Label>
                  <Input
                    type='number'
                    min={10}
                    value={draft.cc.ban_secs}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        cc: {
                          ...draft.cc,
                          ban_secs: Number(e.target.value) || 600,
                        },
                      })
                    }
                  />
                </div>
              </div>
            </>
          )}
        </div>

        <DialogFooter className='sm:justify-between'>
          <span className='self-center text-xs text-destructive'>{error}</span>
          <div className='flex items-center gap-2'>
            <Button variant='outline' onClick={onClose}>
              {t('Cancel', '取消')}
            </Button>
            <Button onClick={handleSubmit} disabled={saving}>
              {saving
                ? t('Saving...', '保存中...')
                : t('Save Changes', '保存生效')}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
