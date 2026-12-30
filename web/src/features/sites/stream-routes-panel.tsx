import { useCallback, useEffect, useState } from 'react'
import { FolderTree, Layers, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import type {
  LoadBalanceStrategy,
  SiteGroup,
  StreamListenerStatus,
  StreamRouteConfig,
} from '@/types/api'
import { api } from '@/lib/api'
import { makeId } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'

interface SiteGroupsDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  groups: SiteGroup[]
  onChanged: () => Promise<void>
}

export function SiteGroupsDialog({
  open,
  onOpenChange,
  groups,
  onChanged,
}: SiteGroupsDialogProps) {
  const { t } = useI18n()
  const [name, setName] = useState('')
  const [comment, setComment] = useState('')
  const [saving, setSaving] = useState(false)

  const handleAdd = async () => {
    if (!name.trim()) return
    setSaving(true)
    try {
      await api.upsertSiteGroup({
        id: '',
        name: name.trim(),
        comment: comment.trim(),
        sort_order: groups.length,
      })
      setName('')
      setComment('')
      toast.success(t('Site group created', '应用分组已创建'))
      await onChanged()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to create group', '创建分组失败')
      )
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (id: string) => {
    try {
      await api.deleteSiteGroup(id)
      toast.success(t('Group deleted', '分组已删除'))
      await onChanged()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to delete group', '删除分组失败')
      )
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-[480px]'>
        <DialogHeader>
          <DialogTitle className='flex items-center gap-2 text-base'>
            <FolderTree className='size-4' />
            {t('Site Groups', '应用分组管理')}
          </DialogTitle>
        </DialogHeader>

        <div className='space-y-4'>
          <div className='grid gap-2 sm:grid-cols-5'>
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t('Group name (e.g. Prod APIs)', '分组名称（如 核心业务）')}
              className='h-9 text-xs sm:col-span-2'
            />
            <Input
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              placeholder={t('Optional notes', '备注')}
              className='h-9 text-xs sm:col-span-2'
            />
            <Button
              size='sm'
              className='h-9 text-xs'
              onClick={handleAdd}
              disabled={saving || !name.trim()}
            >
              <Plus className='size-3.5' />
              {t('Add', '新增')}
            </Button>
          </div>

          <div className='rounded-lg border'>
            {groups.length === 0 ? (
              <p className='py-6 text-center text-xs text-muted-foreground'>
                {t('No site groups yet', '暂无应用分组')}
              </p>
            ) : (
              <div className='divide-y'>
                {groups.map((g) => (
                  <div
                    key={g.id}
                    className='flex items-center justify-between px-3 py-2 text-xs'
                  >
                    <div>
                      <div className='font-medium'>{g.name}</div>
                      {g.comment && (
                        <div className='text-[11px] text-muted-foreground'>
                          {g.comment}
                        </div>
                      )}
                    </div>
                    <Button
                      variant='ghost'
                      size='icon'
                      className='size-7 text-muted-foreground hover:text-destructive'
                      onClick={() => handleDelete(g.id)}
                    >
                      <Trash2 className='size-3.5' />
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        <DialogFooter>
          <Button
            variant='outline'
            size='sm'
            onClick={() => onOpenChange(false)}
          >
            {t('Done', '完成')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function StreamRoutesPanel() {
  const { t } = useI18n()
  const [routes, setRoutes] = useState<StreamRouteConfig[]>([])
  const [statuses, setStatuses] = useState<StreamListenerStatus[]>([])
  const [loading, setLoading] = useState(true)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [draft, setDraft] = useState<StreamRouteConfig>({
    id: '',
    name: '',
    enabled: true,
    listen_port: 15432,
    upstreams: ['127.0.0.1:5432'],
    lb_strategy: 'round_robin',
    proxy_protocol: false,
    connect_timeout_secs: 10,
    comment: '',
  })
  const [upstreamsText, setUpstreamsText] = useState('127.0.0.1:5432')
  const [isEdit, setIsEdit] = useState(false)
  const [saving, setSaving] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.getStreamRoutes()
      setRoutes(res.routes || [])
      setStatuses(res.statuses || [])
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to load stream routes', '加载四层转发失败')
      )
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    load()
  }, [load])

  const openNew = () => {
    setIsEdit(false)
    setDraft({
      id: makeId('stream'),
      name: '',
      enabled: true,
      listen_port: 15432,
      upstreams: ['127.0.0.1:5432'],
      lb_strategy: 'round_robin',
      proxy_protocol: false,
      connect_timeout_secs: 10,
      comment: '',
    })
    setUpstreamsText('127.0.0.1:5432')
    setDialogOpen(true)
  }

  const openEdit = (r: StreamRouteConfig) => {
    setIsEdit(true)
    setDraft({ ...r })
    setUpstreamsText((r.upstreams || []).join('\n'))
    setDialogOpen(true)
  }

  const handleSave = async () => {
    const upstreams = upstreamsText
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean)
    if (!draft.listen_port || upstreams.length === 0) {
      toast.error(
        t(
          'Enter a valid listen port and at least one host:port upstream',
          '请填写有效的监听端口和至少一个上游 host:port'
        )
      )
      return
    }
    setSaving(true)
    try {
      const res = await api.upsertStreamRoute(
        {
          ...draft,
          name: draft.name.trim() || `tcp-${draft.listen_port}`,
          upstreams,
        },
        isEdit
      )
      setStatuses(res.statuses || [])
      toast.success(
        isEdit
          ? t('TCP stream route updated', '四层转发规则已更新')
          : t('TCP stream route created', '四层转发规则已创建')
      )
      setDialogOpen(false)
      await load()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save stream route', '保存四层转发失败')
      )
    } finally {
      setSaving(false)
    }
  }

  const handleToggle = async (r: StreamRouteConfig, enabled: boolean) => {
    try {
      const res = await api.upsertStreamRoute({ ...r, enabled }, true)
      setStatuses(res.statuses || [])
      setRoutes((prev) =>
        prev.map((x) => (x.id === r.id ? { ...x, enabled } : x))
      )
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('Toggle failed', '切换失败')
      )
    }
  }

  const handleDelete = async (id: string) => {
    try {
      const res = await api.deleteStreamRoute(id)
      setStatuses(res.statuses || [])
      toast.success(t('TCP stream route deleted', '四层转发规则已删除'))
      await load()
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('Delete failed', '删除失败')
      )
    }
  }

  return (
    <div className='space-y-3 rounded-xl border border-border/70 bg-card p-4 shadow-2xs'>
      <div className='flex flex-wrap items-center justify-between gap-2'>
        <div className='flex items-center gap-2'>
          <Layers className='size-4 text-primary' />
          <div>
            <h3 className='text-sm font-semibold'>
              {t('L4 TCP Stream Forwarding', '四层 TCP 透明转发（Stream）')}
            </h3>
            <p className='text-xs text-muted-foreground'>
              {t(
                'Hot-reloaded TCP port forwarding protected by NanoWAF IP allow/deny lists and optional PROXY Protocol.',
                '热加载 TCP 端口转发，边缘自动执行 IP 黑白名单拦截并支持 PROXY Protocol'
              )}
            </p>
          </div>
        </div>
        <div className='flex items-center gap-2'>
          <Button
            variant='outline'
            size='icon'
            className='size-8'
            onClick={load}
            disabled={loading}
          >
            <RefreshCw className={`size-3.5 ${loading ? 'animate-spin' : ''}`} />
          </Button>
          <Button size='sm' className='h-8 text-xs' onClick={openNew}>
            <Plus className='size-3.5' />
            {t('Add TCP Stream', '新增四层转发')}
          </Button>
        </div>
      </div>

      {routes.length === 0 ? (
        <p className='py-6 text-center text-xs text-muted-foreground'>
          {t(
            'No L4 TCP stream routes configured yet (e.g. forward TCP :5432, :6379, :2222).',
            '暂未配置四层 TCP 转发规则（可用于数据库、SSH、自定义二进制协议端口代理）'
          )}
        </p>
      ) : (
        <div className='overflow-x-auto rounded-lg border'>
          <Table>
            <TableHeader>
              <TableRow className='bg-muted/30'>
                <TableHead className='w-14'>{t('On', '启用')}</TableHead>
                <TableHead>{t('Name', '名称')}</TableHead>
                <TableHead>{t('Listen Port', '监听端口')}</TableHead>
                <TableHead>{t('Upstreams', '上游目标')}</TableHead>
                <TableHead>{t('Strategy', '负载策略')}</TableHead>
                <TableHead>{t('Status', '运行状态')}</TableHead>
                <TableHead className='text-right'>{t('Actions', '操作')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {routes.map((r) => {
                const st = statuses.find((s) => s.id === r.id)
                return (
                  <TableRow key={r.id}>
                    <TableCell>
                      <Switch
                        checked={r.enabled}
                        onCheckedChange={(v) => handleToggle(r, v)}
                      />
                    </TableCell>
                    <TableCell className='text-xs font-medium'>
                      {r.name}
                      {r.proxy_protocol && (
                        <Badge variant='outline' className='ml-1.5 text-[10px]'>
                          PROXY
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell className='font-mono text-xs'>
                      :{r.listen_port}
                    </TableCell>
                    <TableCell className='font-mono text-xs text-muted-foreground'>
                      {r.upstreams.join(', ')}
                    </TableCell>
                    <TableCell className='font-mono text-xs'>
                      {r.lb_strategy}
                    </TableCell>
                    <TableCell className='text-xs'>
                      {!r.enabled ? (
                        <Badge variant='secondary'>{t('Disabled', '已停用')}</Badge>
                      ) : st?.active ? (
                        <Badge
                          variant='outline'
                          className='border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                        >
                          {t(`Active (${st.active_conns} conn)`, `监听中 (${st.active_conns} 连接)`)}
                        </Badge>
                      ) : (
                        <Badge variant='destructive'>
                          {st?.error || t('Pending', '未绑定')}
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell className='text-right'>
                      <div className='inline-flex items-center gap-1'>
                        <Button
                          variant='ghost'
                          size='sm'
                          className='h-7 text-xs'
                          onClick={() => openEdit(r)}
                        >
                          {t('Edit', '编辑')}
                        </Button>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-7 text-muted-foreground hover:text-destructive'
                          onClick={() => handleDelete(r.id)}
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </div>
      )}

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className='sm:max-w-[460px]'>
          <DialogHeader>
            <DialogTitle className='text-base'>
              {isEdit
                ? t('Edit TCP Stream Route', '编辑四层转发')
                : t('Add TCP Stream Route', '新增四层转发')}
            </DialogTitle>
          </DialogHeader>
          <div className='space-y-3'>
            <div className='grid gap-3 sm:grid-cols-2'>
              <div className='space-y-1.5'>
                <Label className='text-xs'>{t('Name', '名称')}</Label>
                <Input
                  value={draft.name}
                  onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                  placeholder='postgres-proxy'
                  className='h-9 text-xs'
                />
              </div>
              <div className='space-y-1.5'>
                <Label className='text-xs'>{t('Listen Port', '监听端口')}</Label>
                <Input
                  type='number'
                  min={1}
                  max={65535}
                  value={draft.listen_port}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      listen_port: Number(e.target.value) || 0,
                    })
                  }
                  className='h-9 font-mono text-xs'
                />
              </div>
            </div>

            <div className='space-y-1.5'>
              <Label className='text-xs'>
                {t('Upstream Targets (host:port, one per line)', '上游地址（host:port，每行一个）')}
              </Label>
              <Input
                value={upstreamsText}
                onChange={(e) => setUpstreamsText(e.target.value)}
                placeholder='127.0.0.1:5432, 10.0.0.2:5432'
                className='h-9 font-mono text-xs'
              />
            </div>

            <div className='grid gap-3 sm:grid-cols-2'>
              <div className='space-y-1.5'>
                <Label className='text-xs'>{t('LB Strategy', '负载策略')}</Label>
                <Select
                  value={draft.lb_strategy}
                  onValueChange={(v) =>
                    setDraft({ ...draft, lb_strategy: v as LoadBalanceStrategy })
                  }
                >
                  <SelectTrigger className='h-9 text-xs'>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='round_robin'>
                      {t('Round Robin', '轮询')}
                    </SelectItem>
                    <SelectItem value='active_standby'>
                      {t('Active-Standby', '主备')}
                    </SelectItem>
                    <SelectItem value='ip_hash'>
                      {t('IP Hash', 'IP 哈希')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className='flex items-center justify-between rounded-lg border px-3 py-2 self-end h-9'>
                <span className='text-xs'>{t('PROXY Protocol', 'PROXY 协议')}</span>
                <Switch
                  checked={draft.proxy_protocol}
                  onCheckedChange={(v) =>
                    setDraft({ ...draft, proxy_protocol: v })
                  }
                />
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button
              variant='outline'
              size='sm'
              onClick={() => setDialogOpen(false)}
            >
              {t('Cancel', '取消')}
            </Button>
            <Button size='sm' onClick={handleSave} disabled={saving}>
              {saving ? t('Saving...', '保存中...') : t('Save', '保存')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
