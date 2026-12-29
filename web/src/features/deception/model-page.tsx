import { useCallback, useEffect, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import type { ModelSummary, NanoScoreConfig } from '@/types/api'
import { api } from '@/lib/api'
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
import { Switch } from '@/components/ui/switch'
import { Main } from '@/components/layout/main'
import { WafHeader } from '@/components/layout/waf-header'

export function NanoScoreModelPage({
  embedded = false,
}: {
  embedded?: boolean
}) {
  const [summary, setSummary] = useState<ModelSummary | null>(null)
  const [cfg, setCfg] = useState<NanoScoreConfig>({
    enabled: true,
    model_path: 'models/nanoscore.json',
    block_threshold: 72,
    shadow_only: false,
  })
  const [saving, setSaving] = useState(false)
  const [reloading, setReloading] = useState(false)

  const loadData = useCallback(async () => {
    try {
      const [ms, sys] = await Promise.all([
        api.getModelSummary(),
        api.getSystemSettings(),
      ])
      setSummary(ms)
      if (sys.nanoscore) setCfg(sys.nanoscore)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '加载模型信息失败')
    }
  }, [])

  useEffect(() => {
    loadData()
  }, [loadData])

  const handleSave = async () => {
    setSaving(true)
    try {
      await api.updateSystemSettings({ nanoscore: cfg })
      toast.success('NanoScore 模型配置已保存')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '保存失败')
    } finally {
      setSaving(false)
    }
  }

  const handleReload = async () => {
    setReloading(true)
    try {
      const res = await api.reloadModel()
      setSummary(res.summary)
      toast.success(`模型已热重载 (${res.summary.version})`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '重载失败')
    } finally {
      setReloading(false)
    }
  }

  const content = (
    <div className='space-y-4'>
      <div className='flex flex-wrap items-center justify-between gap-2'>
        <div>
          <h2 className='text-base font-semibold tracking-tight'>
            NanoScore 白盒模型
          </h2>
          <p className='text-xs text-muted-foreground'>
            36 维语法与协议特征 GBDT 风险评分引擎，每次判定输出 Top-3 特征归因
          </p>
        </div>
        <Button
          variant='outline'
          size='sm'
          onClick={handleReload}
          disabled={reloading}
        >
          <RefreshCw
            className={`size-3.5 ${reloading ? 'animate-spin' : ''}`}
          />
          热重载模型
        </Button>
      </div>

      <div className='grid gap-4 lg:grid-cols-5'>
          <Card className='lg:col-span-3'>
            <CardHeader>
              <CardTitle>模型运行状态</CardTitle>
              <CardDescription>
                当前加载的决策树规模与 OOD 泛化指标
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className='grid gap-3 sm:grid-cols-3'>
                {[
                  {
                    label: '模型版本',
                    value: summary?.version ?? '-',
                    mono: true,
                  },
                  {
                    label: '决策树数量',
                    value: `${summary?.trees_count ?? 0} 棵`,
                  },
                  {
                    label: '训练样本数',
                    value: String(summary?.trained_samples ?? 0),
                  },
                  {
                    label: 'OOD 检出率 (TPR)',
                    value: `${((summary?.ood_holdout_tpr ?? 0) * 100).toFixed(2)}%`,
                  },
                  {
                    label: 'OOD 误报率 (FPR)',
                    value: `${((summary?.ood_holdout_fpr ?? 0) * 100).toFixed(2)}%`,
                  },
                  {
                    label: '模型来源',
                    value: summary?.source_path || 'builtin-calibrated',
                    mono: true,
                  },
                ].map((item) => (
                  <div key={item.label} className='rounded-lg border p-3.5'>
                    <div className='text-xs text-muted-foreground'>
                      {item.label}
                    </div>
                    <div
                      className={`mt-1 truncate font-semibold tabular-nums ${
                        item.mono ? 'pt-1 font-mono text-xs' : 'text-lg'
                      }`}
                      title={item.value}
                    >
                      {item.value}
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          <Card className='lg:col-span-2'>
            <CardHeader>
              <CardTitle>推理与阈值控制</CardTitle>
              <CardDescription>
                调整高风险升级阻断阈值或启用影子观察
              </CardDescription>
            </CardHeader>
            <CardContent className='space-y-4'>
              <div className='flex items-center justify-between rounded-lg border p-3'>
                <div>
                  <div className='text-sm font-medium'>启用白盒评分</div>
                  <div className='text-xs text-muted-foreground'>
                    输出综合与分项攻击概率
                  </div>
                </div>
                <Switch
                  checked={cfg.enabled}
                  onCheckedChange={(v) => setCfg({ ...cfg, enabled: v })}
                />
              </div>

              <div className='flex items-center justify-between rounded-lg border p-3'>
                <div>
                  <div className='text-sm font-medium'>影子模式</div>
                  <div className='text-xs text-muted-foreground'>
                    仅记录分值，不升级阻断
                  </div>
                </div>
                <Switch
                  checked={cfg.shadow_only}
                  onCheckedChange={(v) => setCfg({ ...cfg, shadow_only: v })}
                />
              </div>

              <div className='space-y-2 rounded-lg border p-3.5'>
                <div className='flex items-center justify-between'>
                  <Label>高风险阈值</Label>
                  <span className='font-mono text-sm font-semibold tabular-nums'>
                    {cfg.block_threshold} / 100
                  </span>
                </div>
                <input
                  type='range'
                  min={40}
                  max={98}
                  value={cfg.block_threshold}
                  onChange={(e) =>
                    setCfg({ ...cfg, block_threshold: Number(e.target.value) })
                  }
                  className='w-full accent-primary'
                />
                <div className='flex justify-between text-xs text-muted-foreground tabular-nums'>
                  <span>40 (严格)</span>
                  <span>72 (推荐)</span>
                  <span>98 (宽松)</span>
                </div>
              </div>
            </CardContent>
            <CardFooter className='justify-end border-t pt-4'>
              <Button onClick={handleSave} disabled={saving}>
                {saving ? '保存中...' : '保存配置'}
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
