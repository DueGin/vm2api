import { useId, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import type { Vm } from '@/types/panel-vm'
import { Copy, ExternalLink } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { copyText } from '@/lib/clipboard'
import { fmtExpiresAt } from '@/lib/format'
import { slotGeminiPlanLabel } from '@/lib/gemini-plan'
import { importErrorMessage } from '@/lib/import-errors'
import { loginAuthCode } from '@/lib/login-terminal'
import { slotRawEmail } from '@/lib/vm-kind'
import { credentialStatus } from '@/lib/vm-status'
import { useNow } from '@/hooks/use-now'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Textarea } from '@/components/ui/textarea'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { StatusMark } from '@/components/status-mark'
import {
  WsTerminal,
  type LoginTerminalHandle,
} from '@/components/ws-terminal-lazy'
import {
  parseGeminiAccountImportText,
  readGeminiAccountImportFile,
} from '@/features/import/gemini-account-import'
import { dashboardQueryOptions } from '@/features/overview/queries'
import { Field } from './detail-section-primitives'
import {
  GeminiCreditsBadge,
  GeminiQuotaOverviewPanel,
} from './gemini-account-quota'
import { prepareLoginTerminal } from './login-terminal-start'
import { vmQueryOptions, vmsListQueryOptions } from './queries'
import { useVmPerms, type VmPerms } from './vm-perms'

type LoginProps = {
  vm: Vm
  perms?: VmPerms
  onCommitted?: () => void
  onNeedProxy?: () => void
}

function GoogleTerminal({
  root,
  onLogin,
}: {
  root: string
  onLogin: () => void
}) {
  const terminal = useRef<LoginTerminalHandle>(null)
  const [url, setUrl] = useState('')
  const [callback, setCallback] = useState('')
  const [connected, setConnected] = useState(false)
  const [submitted, setSubmitted] = useState(false)
  const code = loginAuthCode(callback, 'gemini')
  const inputId = useId()
  const ready = connected && !!url && !submitted
  return (
    <div className='min-w-0 space-y-3'>
      <div className='flex flex-wrap items-center gap-2'>
        <Input
          readOnly
          aria-label='Google 授权链接'
          value={url}
          placeholder='等待容器生成授权链接…'
          className='min-w-40 flex-1 font-mono text-xs'
        />
        <Button
          type='button'
          size='sm'
          variant='outline'
          disabled={!ready}
          onClick={async () => {
            if (await copyText(url)) toast.success('已复制授权链接')
            else toast.error('复制失败，请手动复制链接')
          }}
        >
          <Copy aria-hidden />
          复制
        </Button>
        {ready ? (
          <Button variant='outline' size='sm' asChild>
            <a href={url} target='_blank' rel='noreferrer'>
              <ExternalLink aria-hidden />
              打开授权页
            </a>
          </Button>
        ) : null}
      </div>
      <form
        autoComplete='off'
        className='space-y-2'
        onSubmit={(event) => {
          event.preventDefault()
          if (!ready || !code) return
          if (!terminal.current?.paste(code)) {
            toast.error('授权终端尚未就绪，请重连后重试')
            return
          }
          setCallback('')
          setSubmitted(true)
        }}
      >
        <Label htmlFor={inputId}>Google 回调链接或授权码</Label>
        <div className='flex gap-2'>
          <Input
            id={inputId}
            type='password'
            autoComplete='off'
            spellCheck={false}
            disabled={!ready}
            value={callback}
            onChange={(event) => setCallback(event.target.value)}
            aria-invalid={!!callback.trim() && !code}
          />
          <Button type='submit' disabled={!ready || !code}>
            {submitted ? '等待确认…' : '提交授权码'}
          </Button>
        </div>
        {callback.trim() && !code ? (
          <p role='alert' className='text-xs text-destructive'>
            请输入有效授权码或完整回调链接
          </p>
        ) : null}
      </form>
      <div
        aria-label='容器内 agy 授权终端'
        className='h-[min(360px,55dvh)] min-w-0 rounded-md bg-black/95 p-2'
      >
        <WsTerminal
          ref={terminal}
          ticketPath={root + '/shell-ticket'}
          socketPath={root + '/shell'}
          officialLogin
          authProvider='gemini'
          onConnectionChange={(next) => {
            setConnected(next)
            if (!next) {
              setUrl('')
              setCallback('')
              setSubmitted(false)
            }
          }}
          onAuthUrl={(next) => {
            setUrl(next)
            setSubmitted(false)
          }}
          onLogin={onLogin}
        />
      </div>
    </div>
  )
}

export function GeminiDockerLogin({
  vm,
  perms: override,
  onCommitted,
  onNeedProxy,
}: LoginProps) {
  const qc = useQueryClient()
  const { credential: canManage, geminiCredential: canImport } =
    useVmPerms(override)
  const root = '/api/panel/vms/' + encodeURIComponent(vm.id)
  const info = vm.open_agy
  const now = useNow(60_000)
  const models = info?.models ?? []
  const [confirmClear, setConfirmClear] = useState(false)
  const [file, setFile] = useState<File | null>(null)
  const [raw, setRaw] = useState('')
  const fileInput = useRef<HTMLInputElement>(null)
  const inputId = useId()
  const start = useMutation({
    meta: { vmWrite: true },
    mutationFn: () => prepareLoginTerminal(vm),
  })
  const invalidate = () =>
    Promise.all([
      qc.invalidateQueries({ queryKey: vmQueryOptions(vm.id).queryKey }),
      qc.invalidateQueries({ queryKey: vmsListQueryOptions().queryKey }),
      qc.invalidateQueries({ queryKey: dashboardQueryOptions().queryKey }),
    ])
  const clearInput = () => {
    setRaw('')
    setFile(null)
    if (fileInput.current) fileInput.current.value = ''
  }
  const committed = () => {
    start.reset()
    clearInput()
    if (onCommitted) onCommitted()
    else toast.success('已保存 Google 凭据')
  }
  const write = useMutation({
    meta: { vmWrite: true },
    // 只把操作名交给 mutation 缓存，凭据只用于本次请求。
    mutationFn: async (action: 'import' | 'refresh' | 'clear') => {
      if (action === 'import') {
        const parsed = file
          ? await readGeminiAccountImportFile(file)
          : parseGeminiAccountImportText(raw)
        if (parsed.accounts.length !== 1)
          throw new Error(
            '一个槽位只能导入一个账号，请选择单账号文件或粘贴单个 RT。'
          )
        const account = parsed.accounts[0]
        const { expiry_timestamp, ...credential } = account.oauth_account
        const oauth_account = {
          ...credential,
          email: account.email,
          expiry_date:
            expiry_timestamp == null ? undefined : expiry_timestamp * 1000,
        }
        await api(root + '/gemini/credential', {
          method: 'POST',
          body: JSON.stringify({ oauth_account }),
        })
        return
      }
      const path = action === 'clear' ? '/credential/clear' : '/gemini/refresh'
      await api(root + path, { method: 'POST', body: '{}' })
    },
    onSuccess: (_, action) => {
      if (action === 'import') committed()
      else {
        setConfirmClear(false)
        if (action === 'clear') clearInput()
        toast.success(action === 'clear' ? '已清除凭据' : '已刷新账号与模型')
      }
    },
    onError: (error: Error) => toast.error(importErrorMessage(error)),
    onSettled: () => invalidate(),
  })
  const busy = start.isPending || write.isPending
  const blocked = vm.can_import_credential === false
  return (
    <div className='min-w-0 space-y-3'>
      <Card>
        <CardHeader className='flex flex-row flex-wrap items-center gap-2'>
          <CardTitle className='text-sm'>Google 账号</CardTitle>
          <StatusMark tone={credentialStatus(vm)} variant='pill' />
          {canImport ? (
            <div className='flex flex-wrap gap-2 sm:ms-auto'>
              <Button
                size='sm'
                variant='outline'
                disabled={busy || start.isSuccess}
                loading={write.isPending && write.variables === 'refresh'}
                onClick={() => write.mutate('refresh')}
              >
                刷新账号与模型
              </Button>
              {canManage ? (
                <Button
                  size='sm'
                  variant='destructive-outline'
                  disabled={busy || start.isSuccess}
                  onClick={() => setConfirmClear(true)}
                >
                  清除凭据
                </Button>
              ) : null}
            </div>
          ) : null}
        </CardHeader>
        <CardContent className='divide-y pt-0'>
          <Field label='邮箱'>{slotRawEmail(vm) || '—'}</Field>
          <Field label='套餐'>
            <span className='inline-flex flex-wrap items-center gap-1.5'>
              <span>{slotGeminiPlanLabel(vm) || '—'}</span>
              <GeminiCreditsBadge vm={vm} compact />
            </span>
          </Field>
          {info?.project_id ? (
            <Field label='Project ID'>
              <span className='font-mono text-xs'>{info.project_id}</span>
            </Field>
          ) : null}
          <Field label='模型'>
            <span className='wrap-anywhere'>
              {models.join(' · ') ||
                (info?.models_discovered ? '未发现模型' : '尚未拉取')}
            </span>
          </Field>
          <Field label='上次检查'>{fmtExpiresAt(info?.last_checked_at)}</Field>
          {info?.last_error ? (
            <Field label='最近错误'>
              <span className='wrap-anywhere text-destructive'>
                {info.last_error}
              </span>
            </Field>
          ) : null}
        </CardContent>
        {vm.has_token ? (
          <CardContent className='border-t pt-3'>
            <GeminiQuotaOverviewPanel vm={vm} now={now} />
          </CardContent>
        ) : null}
      </Card>
      {canManage ? (
        <ConfirmDialog
          open={confirmClear}
          onOpenChange={setConfirmClear}
          title='清除 Google 凭据？'
          desc={
            '清除 ' +
            (slotRawEmail(vm) || vm.id) +
            ' 的凭据后，Open AGY 将停止接单，需重新授权。'
          }
          confirmText='清除凭据'
          destructive
          isLoading={write.isPending}
          handleConfirm={() => write.mutate('clear')}
        />
      ) : null}
      {canImport ? (
        blocked ? (
          <div className='flex flex-wrap items-center gap-2 text-sm'>
            请先绑定健康的出口代理。
            {onNeedProxy ? (
              <Button size='sm' onClick={onNeedProxy}>
                去绑定代理
              </Button>
            ) : null}
          </div>
        ) : (
          <Tabs
            defaultValue={canManage ? 'oauth' : 'import'}
            onValueChange={() => {
              clearInput()
              start.reset()
            }}
          >
            {canManage ? (
              <TabsList className='h-auto flex-wrap'>
                <TabsTrigger value='oauth' disabled={busy}>
                  容器内 Google OAuth 交互授权
                </TabsTrigger>
                <TabsTrigger value='import' disabled={busy || start.isSuccess}>
                  使用 RT 或 JSON 导入
                </TabsTrigger>
              </TabsList>
            ) : null}
            {canManage ? (
              <TabsContent value='oauth' className='space-y-3 pt-2'>
                <Button
                  type='button'
                  size='sm'
                  variant={start.isSuccess ? 'outline' : 'default'}
                  disabled={busy}
                  loading={start.isPending}
                  onClick={() =>
                    start.isSuccess ? start.reset() : start.mutate()
                  }
                >
                  {start.isSuccess ? '取消本次授权' : '生成授权链接'}
                </Button>
                {start.isError ? (
                  <p role='alert' className='text-sm text-destructive'>
                    {importErrorMessage(start.error)}
                  </p>
                ) : null}
                {start.isSuccess ? (
                  <GoogleTerminal
                    root={root}
                    onLogin={() => {
                      committed()
                      void invalidate()
                    }}
                  />
                ) : null}
              </TabsContent>
            ) : null}
            <TabsContent value='import' className='space-y-3 pt-2'>
              <Label htmlFor={inputId}>单个 Refresh Token 或账号 JSON</Label>
              <Textarea
                id={inputId}
                autoComplete='off'
                spellCheck={false}
                disabled={busy || !!file}
                value={raw}
                onChange={(e) => setRaw(e.target.value)}
                placeholder='粘贴 1//… 或 JSON，也可在下方选择文件'
              />
              <Input
                type='file'
                ref={fileInput}
                aria-label='选择账号文件'
                accept='.json,.txt,application/json,text/plain'
                disabled={busy || !!raw.trim()}
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              />
              <div className='flex gap-2'>
                <Button
                  type='button'
                  disabled={busy || (!raw.trim() && !file)}
                  loading={write.isPending && write.variables === 'import'}
                  onClick={() => write.mutate('import')}
                >
                  导入账号
                </Button>
                <Button
                  type='button'
                  variant='ghost'
                  disabled={busy}
                  onClick={clearInput}
                >
                  清空输入
                </Button>
              </div>
            </TabsContent>
          </Tabs>
        )
      ) : null}
    </div>
  )
}
