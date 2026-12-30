import { useCallback, useEffect, useState } from 'react'
import { Download, RefreshCw, Upload } from 'lucide-react'
import { toast } from 'sonner'
import type {
  SchemaConfig,
  SchemaEnforcementMode,
  SchemaRegistrySummary,
} from '@/types/api'
import { api } from '@/lib/api'
import { downloadJson } from '@/lib/format'
import { tr, useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { Main } from '@/components/layout/main'
import { WafHeader } from '@/components/layout/waf-header'

export function OpenApiSchemaPage({
  embedded = false,
}: {
  embedded?: boolean
}) {
  const { t } = useI18n()
  const [summary, setSummary] = useState<SchemaRegistrySummary | null>(null)
  const [cfg, setCfg] = useState<SchemaConfig>({
    enabled: true,
    schemas_dir: 'schemas',
    mode: 'shadow',
    block_undocumented_paths: false,
    strict_unknown_params: false,
    auto_discovery: true,
  })
  const [openApiInput, setOpenApiInput] = useState('')
  const [uploading, setUploading] = useState(false)
  const [saving, setSaving] = useState(false)

  const loadData = useCallback(async () => {
    try {
      const [ss, sys] = await Promise.all([
        api.getSchemaSummary(),
        api.getSystemSettings(),
      ])
      setSummary(ss)
      if (sys.schema) setCfg(sys.schema)
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('Failed to load schema status', '加载 Schema 状态失败')
      )
    }
  }, [])

  useEffect(() => {
    loadData()
  }, [loadData])

  const handleSave = async () => {
    setSaving(true)
    try {
      await api.updateSystemSettings({ schema: cfg })
      toast.success(t('OpenAPI Schema policy saved', 'OpenAPI 正向安全策略已保存'))
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Failed to save', '保存失败'))
    } finally {
      setSaving(false)
    }
  }

  const handleUpload = async () => {
    if (!openApiInput.trim()) {
      toast.error(
        t(
          'Please paste or select an OpenAPI JSON file first',
          '请先粘贴或选择 OpenAPI JSON'
        )
      )
      return
    }
    setUploading(true)
    try {
      const res = await api.uploadOpenApi(openApiInput)
      setSummary(res.summary)
      toast.success(
        t(
          `OpenAPI schema loaded (${res.summary.endpoints_count} endpoints / ${res.summary.operations_count} operations)`,
          `OpenAPI 规范已加载 (${res.summary.endpoints_count} 端点 / ${res.summary.operations_count} 操作)`
        )
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to parse OpenAPI JSON', '解析失败')
      )
    } finally {
      setUploading(false)
    }
  }

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      if (typeof reader.result === 'string') setOpenApiInput(reader.result)
    }
    reader.readAsText(file)
  }

  const handleReload = async () => {
    try {
      const res = await api.reloadSchemas()
      setSummary(res.summary)
      toast.success(
        t(
          'OpenAPI schemas reloaded from directory',
          '已从目录重载 OpenAPI 规范'
        )
      )
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Failed to reload', '重载失败'))
    }
  }

  const handleExport = async () => {
    try {
      const spec = await api.exportOpenApi()
      downloadJson(spec, `nanowaf-openapi-${Date.now()}.json`)
      toast.success(
        t(
          'Exported auto-discovered OpenAPI 3.0.3 specification',
          '已导出自动发现的 OpenAPI 3.0.3 规范'
        )
      )
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Failed to export', '导出失败'))
    }
  }

  const content = (
    <div className='space-y-4'>
      <div className='flex flex-wrap items-center justify-between gap-2'>
        <div>
          <h2 className='text-base font-semibold tracking-tight'>
            {t('OpenAPI Schema', 'OpenAPI 正向安全')}
          </h2>
          <p className='text-xs text-muted-foreground'>
            {t(
              'Validate paths, parameters, and JSON bodies against OpenAPI 3.x contracts with automatic baseline discovery.',
              '按 OpenAPI 3.x 接口契约严格校验路径、参数与 JSON 字段，并支持自动基线发现'
            )}
          </p>
        </div>
        <div className='flex items-center gap-2'>
          <Button variant='outline' size='sm' onClick={handleReload}>
            <RefreshCw className='size-3.5' />
            {t('Reload Directory', '重载目录')}
          </Button>
          <Button size='sm' onClick={handleExport}>
            <Download className='size-3.5' />
            {t('Export Discovered OpenAPI', '导出自动发现 OpenAPI')}
          </Button>
        </div>
      </div>

      <div className='grid gap-4 lg:grid-cols-5'>
        <Card className='lg:col-span-2'>
          <CardHeader>
            <CardTitle>{t('Validation Policy', '校验策略')}</CardTitle>
            <CardDescription>
              {t(
                'OpenAPI 3.x contract validation and auto-discovery',
                'OpenAPI 3.x 契约校验与自动学习'
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className='space-y-4'>
            <div className='grid grid-cols-3 divide-x rounded-md border text-center'>
              <div className='p-3'>
                <div className='text-xs text-muted-foreground'>
                  {t('Loaded Endpoints', '已载入端点')}
                </div>
                <div className='mt-0.5 text-lg font-bold tabular-nums'>
                  {summary?.endpoints_count ?? 0}
                </div>
              </div>
              <div className='p-3'>
                <div className='text-xs text-muted-foreground'>
                  {t('Operations', '操作数')}
                </div>
                <div className='mt-0.5 text-lg font-bold tabular-nums'>
                  {summary?.operations_count ?? 0}
                </div>
              </div>
              <div className='p-3'>
                <div className='text-xs text-muted-foreground'>
                  {t('Auto-Discovered', '自动发现')}
                </div>
                <div className='mt-0.5 text-lg font-bold tabular-nums'>
                  {summary?.discovered_endpoints_count ?? 0}
                </div>
              </div>
            </div>

            <div className='flex items-center justify-between'>
              <Label>
                {t('Enable OpenAPI Schema Validation', '启用 OpenAPI 正向校验')}
              </Label>
              <Switch
                checked={cfg.enabled}
                onCheckedChange={(v) => setCfg({ ...cfg, enabled: v })}
              />
            </div>

            <div className='grid gap-2'>
              <Label>{t('Enforcement Mode', '执行模式')}</Label>
              <Select
                value={cfg.mode}
                onValueChange={(v) =>
                  setCfg({ ...cfg, mode: v as SchemaEnforcementMode })
                }
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='off'>{t('Off', '关闭')}</SelectItem>
                  <SelectItem value='shadow'>
                    {t('Shadow', '影子模式')}
                  </SelectItem>
                  <SelectItem value='enforce'>
                    {t('Enforce', '强阻断')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className='space-y-3 border-t pt-3'>
              <div className='flex items-center justify-between'>
                <div>
                  <div className='text-sm font-medium'>
                    {t('Block Undocumented Shadow APIs', '阻断未登记影子 API')}
                  </div>
                  <div className='text-xs text-muted-foreground'>
                    {t(
                      'Reject request paths not defined in the schema',
                      '拒绝规范中不存在的路径'
                    )}
                  </div>
                </div>
                <Switch
                  checked={cfg.block_undocumented_paths}
                  onCheckedChange={(v) =>
                    setCfg({ ...cfg, block_undocumented_paths: v })
                  }
                />
              </div>
              <div className='flex items-center justify-between'>
                <div>
                  <div className='text-sm font-medium'>
                    {t('Block Undeclared Parameters', '禁止未声明参数')}
                  </div>
                  <div className='text-xs text-muted-foreground'>
                    {t(
                      'Block query parameters or JSON fields absent from the contract',
                      '拦截未在契约定义的查询或 JSON 字段'
                    )}
                  </div>
                </div>
                <Switch
                  checked={cfg.strict_unknown_params}
                  onCheckedChange={(v) =>
                    setCfg({ ...cfg, strict_unknown_params: v })
                  }
                />
              </div>
              <div className='flex items-center justify-between'>
                <div>
                  <div className='text-sm font-medium'>
                    {t('Auto Baseline Discovery', '自动基线发现')}
                  </div>
                  <div className='text-xs text-muted-foreground'>
                    {t(
                      'Automatically learn parameter type constraints when undocumented',
                      '无文档时自动学习接口参数类型约束'
                    )}
                  </div>
                </div>
                <Switch
                  checked={cfg.auto_discovery}
                  onCheckedChange={(v) =>
                    setCfg({ ...cfg, auto_discovery: v })
                  }
                />
              </div>
            </div>
          </CardContent>
          <CardFooter className='justify-end border-t pt-4'>
            <Button onClick={handleSave} disabled={saving}>
              {saving ? t('Saving...', '保存中...') : t('Save Policy', '保存策略')}
            </Button>
          </CardFooter>
        </Card>

        <Card className='lg:col-span-3'>
          <CardHeader className='flex flex-row items-start justify-between space-y-0'>
            <div>
              <CardTitle>
                {t('Import OpenAPI 3.x JSON', '导入 OpenAPI 3.x JSON')}
              </CardTitle>
              <CardDescription>
                {t(
                  'Paste or upload a schema file to compile and apply with zero downtime',
                  '粘贴或上传规范文件，零停机编译生效'
                )}
              </CardDescription>
            </div>
            <Button variant='outline' size='sm' asChild>
              <label className='cursor-pointer'>
                <Upload className='size-3.5' />
                {t('Select JSON File', '选择 JSON 文件')}
                <input
                  type='file'
                  accept='.json,application/json'
                  onChange={handleFileChange}
                  className='hidden'
                />
              </label>
            </Button>
          </CardHeader>
          <CardContent>
            <Textarea
              rows={16}
              value={openApiInput}
              onChange={(e) => setOpenApiInput(e.target.value)}
              placeholder={`{\n  "openapi": "3.0.3",\n  "info": { "title": "My API", "version": "1.0.0" },\n  "paths": {}\n}`}
              className='font-mono text-xs'
            />
          </CardContent>
          <CardFooter className='justify-end border-t pt-4'>
            <Button onClick={handleUpload} disabled={uploading}>
              <Upload className='size-4' />
              {uploading
                ? t('Loading...', '加载中...')
                : t('Upload & Hot Reload', '上传并热生效')}
            </Button>
          </CardFooter>
        </Card>
      </div>
    </div>
  )

  if (embedded) return content

  return (
    <>
      <WafHeader />
      <Main>{content}</Main>
    </>
  )
}
