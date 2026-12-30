import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { ArrowLeft, ChevronDown, Info, Save } from 'lucide-react'
import { toast } from 'sonner'
import type { ModuleMode, PolicyModulesConfig } from '@/types/api'
import { api } from '@/lib/api'
import { tr, useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import { Main } from '@/components/layout/main'
import { WafHeader } from '@/components/layout/waf-header'

interface ModuleMeta {
  key: keyof PolicyModulesConfig
  name: string
  nameZh: string
  layer: string
  layerZh: string
  desc: string
  descZh: string
}

const MODULES_META: ModuleMeta[] = [
  {
    key: 'sqli',
    name: 'SQL Injection',
    nameZh: 'SQL 注入检测',
    layer: 'L1 SQL AST',
    layerZh: 'L1 SQL AST',
    desc: 'Detects constant folding, tautologies, stacked queries, and blind time-based functions',
    descZh: '识别常量折叠、永真条件、堆叠查询与盲注延时函数',
  },
  {
    key: 'xss',
    name: 'Cross-Site Scripting (XSS)',
    nameZh: 'XSS 检测',
    layer: 'L1 HTML/JS AST',
    layerZh: 'L1 HTML/JS AST',
    desc: 'Detects event handler injection, script tags, and obfuscated JavaScript payloads',
    descZh: '检测事件属性注入、脚本标签与 JS 混淆执行载荷',
  },
  {
    key: 'rce',
    name: 'Remote Code Execution (RCE)',
    nameZh: '命令注入检测',
    layer: 'L1 Shell',
    layerZh: 'L1 Shell',
    desc: 'Blocks shell variable splitting, command piping, backticks, and script backdoors',
    descZh: '防御 Shell 变量拆分、管道拼接、反引号与脚本后门',
  },
  {
    key: 'code_injection',
    name: 'Code / Expression Injection',
    nameZh: '代码注入检测',
    layer: 'L1 Code',
    layerZh: 'L1 代码层',
    desc: 'Blocks PHP/Java/OGNL/SpEL dynamic code and expression evaluation payloads',
    descZh: '拦截 PHP / Java / OGNL / SpEL 动态代码与表达式注入',
  },
  {
    key: 'path_traversal',
    name: 'Path Traversal',
    nameZh: '路径穿越检测',
    layer: 'L1 Path',
    layerZh: 'L1 路径层',
    desc: 'Blocks multi-encoded directory traversal and sensitive file probes',
    descZh: '拦截多层编码目录穿越与敏感文件探测',
  },
  {
    key: 'file_include',
    name: 'File Inclusion (LFI / RFI)',
    nameZh: '文件包含检测',
    layer: 'L1 Include',
    layerZh: 'L1 包含层',
    desc: 'Blocks stream wrapper protocols (php://, phar://, expect://, jar:) and remote inclusion',
    descZh: '拦截伪协议流包装器与本地/远程文件包含',
  },
  {
    key: 'file_upload',
    name: 'Malicious File Upload',
    nameZh: '文件上传检测',
    layer: 'L1 Upload',
    layerZh: 'L1 上传层',
    desc: 'Blocks executable script extensions, double-extension bypasses, and webshell uploads',
    descZh: '拦截可执行脚本后缀、双后缀绕过与 WebShell 文件上传',
  },
  {
    key: 'ssti',
    name: 'SSTI / Expression Injection',
    nameZh: '模板注入 / 表达式检测',
    layer: 'L1 EL/JNDI',
    layerZh: 'L1 EL/JNDI',
    desc: 'Blocks template sandbox escapes, OGNL/SpEL payloads, and nested Log4Shell lookups',
    descZh: '阻断模板沙箱逃逸、OGNL/SpEL 及 Log4Shell 嵌套 lookup',
  },
  {
    key: 'ssrf',
    name: 'Server-Side Request Forgery (SSRF)',
    nameZh: 'SSRF 检测',
    layer: 'L1 SSRF',
    layerZh: 'L1 SSRF',
    desc: 'Detects obfuscated private IP encodings, loopback addresses, and cloud metadata probes',
    descZh: '识别变形内网 IP 编码、回环地址与云实例元数据访问',
  },
  {
    key: 'xxe',
    name: 'XML External Entity (XXE)',
    nameZh: 'XXE 实体注入检测',
    layer: 'L1 XML',
    layerZh: 'L1 XML',
    desc: 'Blocks external entity declarations and out-of-band DTD exfiltration probes',
    descZh: '禁止 XML 外部实体声明与 DTD 外带数据探测',
  },
  {
    key: 'deserialization',
    name: 'Java / PHP / YAML Deserialization',
    nameZh: 'Java / PHP / YAML 反序列化',
    layer: 'L1 Gadget',
    layerZh: 'L1 Gadget',
    desc: 'Detects Fastjson @type, native Java serialization, PHP objects, and YAML chains',
    descZh: '检测 Fastjson @type、Java 原生序列化、PHP 对象与危险 YAML 链',
  },
  {
    key: 'dotnet_deser',
    name: '.NET Deserialization',
    nameZh: '.NET 反序列化检测',
    layer: 'L1 .NET',
    layerZh: 'L1 .NET',
    desc: 'Detects BinaryFormatter streams and Json.NET / XAML / SOAP unsafe type bindings',
    descZh: '检测 .NET BinaryFormatter 与 Json.NET / XAML / SOAP 不安全类型绑定',
  },
  {
    key: 'csrf',
    name: 'Cross-Site Request Forgery (CSRF)',
    nameZh: 'CSRF 跨站伪造检测',
    layer: 'L1 CSRF',
    layerZh: 'L1 CSRF',
    desc: 'Optional Origin/Referer host validation on cookie-authenticated state-changing requests',
    descZh: '对携带 Cookie 的写操作请求校验 Origin / Referer 来源一致性（默认按需开启）',
  },
  {
    key: 'graphql',
    name: 'GraphQL Abuse Protection',
    nameZh: 'GraphQL 滥用检测',
    layer: 'L1 GraphQL',
    layerZh: 'L1 GraphQL',
    desc: 'Limits query nesting depth, alias amplification, and unauthorized introspection',
    descZh: '限制查询嵌套深度、别名放大攻击与未授权内省查询',
  },
  {
    key: 'protocol',
    name: 'Malformed HTTP / Smuggling',
    nameZh: '畸形 HTTP 协议检测',
    layer: 'L0 Protocol',
    layerZh: 'L0 协议层',
    desc: 'Blocks CL.TE/TE.CL smuggling, illegal control characters, and decompression bombs',
    descZh: '阻断 CL.TE/TE.CL 走私、非法控制字符与解压炸弹',
  },
  {
    key: 'response_dlp',
    name: 'Response DLP',
    nameZh: '响应防泄漏 DLP',
    layer: 'L3 Response',
    layerZh: 'L3 响应层',
    desc: 'Prevents private key and credential leaks and suppresses 5xx stack traces triggered by scanners',
    descZh: '阻止私钥与敏感凭据外泄，并折叠扫描器触发的 5xx 堆栈',
  },
  {
    key: 'anti_ai_scanner',
    name: 'Anti-AI Agent & Scanner',
    nameZh: '反 AI 与扫描器检测',
    layer: 'L2 Anti-AI',
    layerZh: 'L2 反AI层',
    desc: 'Detects automated probing and 3x mutation loops, escalating to fingerprint poisoning and Sinkhole isolation',
    descZh: '识别自动化探测、3x 变异闭环并升级为指纹投毒与黑洞隔离',
  },
]

const MODE_OPTIONS: {
  id: ModuleMode
  label: string
  labelZh: string
}[] = [
  { id: 'disable', label: 'Disabled', labelZh: '禁用' },
  { id: 'monitor', label: 'Monitor', labelZh: '仅观察' },
  { id: 'default', label: 'Balanced', labelZh: '平衡防护' },
  { id: 'strict', label: 'Strict', labelZh: '高强度防护' },
]

export function AttackModulesPage({
  embedded = false,
  onBack,
}: {
  embedded?: boolean
  onBack?: () => void
}) {
  const { t, isZh } = useI18n()
  const [saved, setSaved] = useState<PolicyModulesConfig | null>(null)
  const [draft, setDraft] = useState<PolicyModulesConfig | null>(null)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)

  const loadModules = useCallback(async () => {
    setLoading(true)
    try {
      const cfg = await api.getPolicyModules()
      setSaved(cfg)
      setDraft(cfg)
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr(
              'Failed to load detection module configuration',
              '加载语义模块配置失败'
            )
      )
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadModules()
  }, [loadModules])

  const dirtyCount = useMemo(() => {
    if (!saved || !draft) return 0
    return MODULES_META.reduce(
      (acc, m) => (saved[m.key] !== draft[m.key] ? acc + 1 : acc),
      0
    )
  }, [saved, draft])

  const applyBatch = (mode: ModuleMode) => {
    if (!draft) return
    const next = { ...draft }
    for (const m of MODULES_META) next[m.key] = mode
    setDraft(next)
  }

  const handleSaveAll = async () => {
    if (!draft) return
    setSaving(true)
    try {
      const res = await api.updatePolicyModules(draft)
      const persisted = res.modules || draft
      setSaved(persisted)
      setDraft(persisted)
      toast.success(
        t(
          `All ${MODULES_META.length} detection modules saved and hot-reloaded`,
          `${MODULES_META.length} 项语义分析模块配置已保存并热生效`
        )
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save configuration', '保存失败')
      )
    } finally {
      setSaving(false)
    }
  }

  const cardBody = (
    <div className='overflow-hidden rounded-xl border border-border/60 bg-card shadow-[0_1px_2px_rgba(15,23,42,0.03)]'>
      {/* SafeLine-style quiet header: title + batch dropdown + back + save */}
      <div className='flex flex-wrap items-center justify-between gap-3 border-b border-border/50 px-6 py-4'>
        <div className='space-y-0.5'>
          <div className='flex items-center gap-2'>
            <h2 className='text-[15px] font-semibold text-foreground'>
              {t('Semantic Detection Modules', '语义分析模块')}
            </h2>
            {dirtyCount > 0 && (
              <Badge variant='secondary' className='text-[11px] font-normal'>
                {t(`${dirtyCount} unsaved`, `${dirtyCount} 项待保存`)}
              </Badge>
            )}
          </div>
          <p className='text-xs text-muted-foreground'>
            {t(
              'Batch changes apply to all modules; click Save to hot-reload without restarting.',
              '批量配置会作用于全部语义检测模块，请确认后再保存。'
            )}
          </p>
        </div>

        <div className='flex flex-wrap items-center gap-2'>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant='outline'
                size='sm'
                className='h-8 text-xs'
                disabled={!draft}
              >
                {t('Set all to', '批量配置为')}
                <ChevronDown className='ms-1 size-3.5' />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align='end' className='w-40'>
              <DropdownMenuItem onClick={() => applyBatch('default')}>
                <span className='size-2 rounded-full bg-emerald-500' />
                {t('All Balanced', '全部平衡防护')}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => applyBatch('strict')}>
                <span className='size-2 rounded-full bg-destructive' />
                {t('All Strict', '全部高强度防护')}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => applyBatch('monitor')}>
                <span className='size-2 rounded-full bg-sky-500' />
                {t('All Monitor', '全部仅观察')}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => applyBatch('disable')}>
                <span className='size-2 rounded-full bg-muted-foreground/40' />
                {t('Disable All', '全部禁用')}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>

          {onBack ? (
            <Button
              variant='outline'
              size='sm'
              className='h-8 text-xs'
              onClick={onBack}
            >
              <ArrowLeft className='size-3.5' />
              {t('Back', '返回')}
            </Button>
          ) : (
            !embedded && (
              <Button
                variant='outline'
                size='sm'
                className='h-8 text-xs'
                asChild
              >
                <Link to='/attack'>
                  <ArrowLeft className='size-3.5' />
                  {t('Back', '返回')}
                </Link>
              </Button>
            )
          )}

          <Button
            size='sm'
            className='h-8 gap-1.5 px-4 text-xs'
            disabled={!draft || saving || dirtyCount === 0}
            onClick={handleSaveAll}
          >
            <Save className='size-3.5' />
            {saving ? t('Saving...', '保存中...') : t('Save', '保存')}
          </Button>
        </div>
      </div>

      {/* SafeLine-style airy 4-column borderless radio matrix */}
      {loading || !draft ? (
        <div className='py-16 text-center text-sm text-muted-foreground'>
          {t('Loading detection modules...', '正在加载语义分析模块...')}
        </div>
      ) : (
        <div className='divide-y divide-border/40 px-6 py-2'>
          {MODULES_META.map((m) => {
            const current = draft[m.key]
            const changed = saved && saved[m.key] !== current
            const modName = isZh ? m.nameZh : m.name
            const modDesc = isZh ? m.descZh : m.desc
            return (
              <div
                key={m.key}
                className='grid grid-cols-1 items-center gap-3 py-3.5 sm:grid-cols-[minmax(190px,1.2fr)_repeat(4,minmax(90px,1fr))]'
              >
                <div className='flex min-w-0 items-center gap-1.5'>
                  <span className='truncate text-sm text-foreground'>
                    {modName}
                  </span>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <button
                        type='button'
                        className='inline-flex size-4 shrink-0 items-center justify-center rounded-full text-muted-foreground/60 hover:text-foreground'
                        aria-label={modDesc}
                      >
                        <Info className='size-3' />
                      </button>
                    </TooltipTrigger>
                    <TooltipContent side='right' className='max-w-xs text-xs'>
                      <span className='font-mono text-[10px] opacity-75'>
                        [{isZh ? m.layerZh : m.layer}]
                      </span>{' '}
                      {modDesc}
                    </TooltipContent>
                  </Tooltip>
                  {changed && (
                    <span className='size-1.5 shrink-0 rounded-full bg-amber-500' />
                  )}
                </div>

                {MODE_OPTIONS.map((opt) => {
                  const selected = current === opt.id
                  return (
                    <button
                      key={opt.id}
                      type='button'
                      role='radio'
                      aria-checked={selected}
                      onClick={() =>
                        setDraft((prev) =>
                          prev ? { ...prev, [m.key]: opt.id } : prev
                        )
                      }
                      className='inline-flex items-center gap-2.5 text-left text-xs transition-colors hover:text-foreground'
                    >
                      <span
                        className={`flex size-4 shrink-0 items-center justify-center rounded-full border transition-colors ${
                          selected
                            ? 'border-teal-500 bg-teal-500/10'
                            : 'border-muted-foreground/35 bg-transparent'
                        }`}
                      >
                        {selected && (
                          <span className='size-2 rounded-full bg-teal-500' />
                        )}
                      </span>
                      <span
                        className={
                          selected
                            ? 'font-medium text-foreground'
                            : 'text-muted-foreground'
                        }
                      >
                        {isZh ? opt.labelZh : opt.label}
                      </span>
                    </button>
                  )
                })}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )

  if (embedded) return cardBody

  return (
    <>
      <WafHeader
        breadcrumbs={[
          { label: t('Attack Protection', '攻击防护'), to: '/attack' },
          { label: t('Detection Modules', '语义分析模块') },
        ]}
      />
      <Main className='space-y-4'>{cardBody}</Main>
    </>
  )
}
