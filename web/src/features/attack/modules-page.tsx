import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { ArrowLeft, Check, ChevronDown, Save } from 'lucide-react'
import { toast } from 'sonner'
import type { ModuleMode, PolicyModulesConfig } from '@/types/api'
import { api } from '@/lib/api'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Main } from '@/components/layout/main'
import { WafHeader } from '@/components/layout/waf-header'

interface ModuleMeta {
  key: keyof PolicyModulesConfig
  name: string
  layer: string
  desc: string
}

const MODULES_META: ModuleMeta[] = [
  {
    key: 'sqli',
    name: 'SQL 注入',
    layer: 'L1 SQL AST',
    desc: '识别常量折叠、永真条件、堆叠查询与盲注延时函数',
  },
  {
    key: 'xss',
    name: 'XSS 跨站脚本',
    layer: 'L1 HTML/JS AST',
    desc: '检测事件属性注入、脚本标签与 JS 混淆执行载荷',
  },
  {
    key: 'rce',
    name: 'RCE 命令与代码执行',
    layer: 'L1 Shell',
    desc: '防御 Shell 变量拆分、管道拼接、反引号与脚本后门',
  },
  {
    key: 'path_traversal',
    name: '路径穿越 / LFI',
    layer: 'L1 Path',
    desc: '拦截多层编码目录穿越、伪协议读取与敏感文件探测',
  },
  {
    key: 'ssti',
    name: 'SSTI / 表达式注入',
    layer: 'L1 EL/JNDI',
    desc: '阻断模板沙箱逃逸、OGNL/SpEL 及 Log4Shell 嵌套 lookup',
  },
  {
    key: 'ssrf',
    name: 'SSRF 服务端请求伪造',
    layer: 'L1 SSRF',
    desc: '识别变形内网 IP 编码、回环地址与云实例元数据访问',
  },
  {
    key: 'xxe',
    name: 'XXE 实体注入',
    layer: 'L1 XML',
    desc: '禁止 XML 外部实体声明与 DTD 外带数据探测',
  },
  {
    key: 'deserialization',
    name: '反序列化攻击',
    layer: 'L1 Gadget',
    desc: '检测 Fastjson @type、Java 原生序列化与危险 YAML 链',
  },
  {
    key: 'graphql',
    name: 'GraphQL 滥用防护',
    layer: 'L1 GraphQL',
    desc: '限制查询嵌套深度、别名放大攻击与未授权内省查询',
  },
  {
    key: 'protocol',
    name: 'HTTP 协议反走私',
    layer: 'L0 协议层',
    desc: '阻断 CL.TE/TE.CL 走私、非法控制字符与解压炸弹',
  },
  {
    key: 'response_dlp',
    name: '响应防泄漏 DLP',
    layer: 'L3 响应层',
    desc: '阻止私钥与敏感凭据外泄，并折叠扫描器触发的 5xx 堆栈',
  },
  {
    key: 'anti_ai_scanner',
    name: '反 AI Agent 与扫描器',
    layer: 'L2 反AI层',
    desc: '识别自动化探测、3x 变异闭环并升级为指纹投毒与黑洞隔离',
  },
]

const MODE_OPTIONS: {
  id: ModuleMode
  label: string
  dot: string
}[] = [
  { id: 'disable', label: '禁用', dot: 'bg-muted-foreground/40' },
  { id: 'monitor', label: '仅观察', dot: 'bg-sky-500' },
  { id: 'default', label: '平衡防护', dot: 'bg-emerald-500' },
  { id: 'strict', label: '高强度防护', dot: 'bg-destructive' },
]

export function AttackModulesPage({
  embedded = false,
}: {
  embedded?: boolean
}) {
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
      toast.error(err instanceof Error ? err.message : '加载语义模块配置失败')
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
      toast.success('12 项语义分析模块配置已保存并热生效')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '保存失败')
    } finally {
      setSaving(false)
    }
  }

  const actionButtons = (
    <div className='flex flex-wrap items-center gap-2'>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant='outline'
            size='sm'
            className='h-8 bg-background text-xs'
            disabled={!draft}
          >
            批量配置为
            <ChevronDown className='ms-1 size-3.5' />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align='end' className='w-40'>
          <DropdownMenuItem onClick={() => applyBatch('default')}>
            <span className='size-2 rounded-full bg-emerald-500' />
            全部平衡防护
          </DropdownMenuItem>
          <DropdownMenuItem onClick={() => applyBatch('strict')}>
            <span className='size-2 rounded-full bg-destructive' />
            全部高强度防护
          </DropdownMenuItem>
          <DropdownMenuItem onClick={() => applyBatch('monitor')}>
            <span className='size-2 rounded-full bg-sky-500' />
            全部仅观察
          </DropdownMenuItem>
          <DropdownMenuItem onClick={() => applyBatch('disable')}>
            <span className='size-2 rounded-full bg-muted-foreground/40' />
            全部禁用
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>

      {!embedded && (
        <Button
          variant='outline'
          size='sm'
          className='h-8 bg-card text-xs'
          asChild
        >
          <Link to='/attack'>
            <ArrowLeft className='size-3.5' />
            返回
          </Link>
        </Button>
      )}

      <Button
        size='sm'
        className='h-8 gap-1.5 px-3.5 text-xs'
        disabled={!draft || saving || dirtyCount === 0}
        onClick={handleSaveAll}
      >
        {saving ? (
          <span>保存中...</span>
        ) : (
          <>
            <Save className='size-3.5' />
            保存配置
            {dirtyCount > 0 && (
              <Badge
                variant='secondary'
                className='ms-1 rounded-full px-1.5 py-0 font-mono text-[10px]'
              >
                {dirtyCount}
              </Badge>
            )}
          </>
        )}
      </Button>
    </div>
  )

  const cardBody = (
    <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
      <div className='flex flex-wrap items-center justify-between gap-3 border-b border-border/60 bg-muted/20 px-5 py-3.5'>
        <div className='flex items-center gap-2 text-xs text-muted-foreground'>
          <span>调节 12 项语义引擎防护强度，修改后点击右侧「保存配置」即时热生效</span>
          {dirtyCount > 0 && (
            <Badge variant='secondary' className='font-normal'>
              {dirtyCount} 项待保存
            </Badge>
          )}
        </div>
        {actionButtons}
      </div>

      {loading || !draft ? (
        <div className='py-16 text-center text-sm text-muted-foreground'>
          正在加载语义分析模块...
        </div>
      ) : (
        <div className='divide-y divide-border/60'>
          {MODULES_META.map((m) => {
            const current = draft[m.key]
            const changed = saved && saved[m.key] !== current
            return (
              <div
                key={m.key}
                className='flex flex-col justify-between gap-4 px-5 py-4 transition-colors hover:bg-muted/20 lg:flex-row lg:items-center'
              >
                <div className='min-w-0 space-y-1'>
                  <div className='flex flex-wrap items-center gap-2'>
                    <span className='text-sm font-medium text-foreground'>
                      {m.name}
                    </span>
                    <Badge
                      variant='outline'
                      className='font-mono text-[11px] font-normal text-muted-foreground'
                    >
                      {m.layer}
                    </Badge>
                    {changed && (
                      <Badge
                        variant='secondary'
                        className='text-[10px] font-normal'
                      >
                        未保存
                      </Badge>
                    )}
                  </div>
                  <p className='text-xs text-muted-foreground'>{m.desc}</p>
                </div>

                <div
                  role='radiogroup'
                  aria-label={`${m.name} 防护等级`}
                  className='grid shrink-0 grid-cols-2 gap-2 sm:flex sm:items-center sm:gap-2'
                >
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
                        className={`inline-flex h-8 items-center justify-center gap-2 rounded-lg border px-3 text-xs transition-all sm:justify-start ${
                          selected
                            ? 'border-foreground/35 bg-muted/80 font-medium text-foreground shadow-2xs'
                            : 'border-border/70 bg-transparent text-muted-foreground hover:border-border hover:bg-muted/30 hover:text-foreground'
                        }`}
                      >
                        <span
                          className={`flex size-3.5 items-center justify-center rounded-full border ${
                            selected
                              ? 'border-foreground bg-foreground text-background'
                              : 'border-muted-foreground/40'
                          }`}
                        >
                          {selected && <Check className='size-2.5 stroke-[3]' />}
                        </span>
                        <span className={`size-1.5 rounded-full ${opt.dot}`} />
                        <span>{opt.label}</span>
                      </button>
                    )
                  })}
                </div>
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
          { label: '攻击防护', to: '/attack' },
          { label: '语义分析模块' },
        ]}
      />

      <Main className='space-y-6'>
        <div className='space-y-1'>
          <h1 className='text-xl font-semibold tracking-tight'>语义分析模块</h1>
          <p className='text-sm text-muted-foreground'>
            调节 12 项内置语义引擎的灵敏度等级；修改后点击「保存配置」一次性热生效
          </p>
        </div>
        {cardBody}
      </Main>
    </>
  )
}
