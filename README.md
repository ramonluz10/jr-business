# SEM NOME — Plataforma SaaS multiempresa

Plataforma SaaS multiempresa em React/Vite, Node/Express e PostgreSQL. O sistema mantém os módulos de produtos, estoque, clientes e vendas e inclui uma Central de Configurações.

## Requisitos
- Node.js 20+
- PostgreSQL 14+
- npm

## 1. Banco de dados
Crie um banco PostgreSQL, por exemplo `sem_nome`, e execute:

```bash
psql -U postgres -d sem_nome -f backend/sql/schema.sql
```

## 2. Backend
```bash
cd backend
cp .env.example .env
# Configure DATABASE_URL, JWT_SECRET e INTEGRATION_SECRET_KEY
npm install
npm run setup-db
npm run dev
```
API em `http://localhost:3001`.

## 3. Frontend
Em outro terminal:
```bash
cd frontend
npm install
npm run dev
```
Acesse `http://localhost:5173`.

## Publicação no Render
O arquivo `render.yaml` configura o frontend, a API e o PostgreSQL no plano gratuito do Render. Para publicar, conecte o repositório GitHub `ramonluz10/jr-business` a um novo Blueprint no Render e aplique a configuração.

O plano gratuito é temporário e limitado: a API pode dormir após inatividade, e o PostgreSQL gratuito pode expirar. Não use o plano gratuito para dados empresariais de produção; avalie serviço pago, retenção, disponibilidade, backups independentes e requisitos LGPD antes de colocar dados reais.

Configure `INTEGRATION_SECRET_KEY` no ambiente do serviço backend com um segredo aleatório de pelo menos 32 caracteres. Não reutilize `JWT_SECRET`. Alterá-lo torna credenciais de integração já criptografadas ilegíveis.

## Aplicar schema/migrações
`backend/sql/schema.sql` usa `CREATE TABLE IF NOT EXISTS` e `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, preservando os registros das tabelas existentes. Aplique com:

```bash
cd backend
npm run setup-db
```

Faça primeiro um backup do banco e confira a execução em um ambiente de teste antes de produção.

## Primeiro acesso
Na tela de login, escolha **Criar empresa** e informe nome da empresa, seu nome, e-mail e senha. Isso cria a empresa e o primeiro usuário como proprietário.

## O que está implementado
- Cadastro de empresa e proprietário.
- Login, bloqueio após tentativas, sessões persistidas e senhas com bcrypt.
- Autenticação JWT, autorização por perfil/usuário e limites de módulos por plano.
- Isolamento multiempresa nas rotas de negócio e filiais associadas.
- Dashboard com totais calculados no PostgreSQL.
- Produtos, clientes e vendas com associação opcional a filiais.
- Registro de venda com transação SQL e baixa de estoque.
- Dados da empresa, preferências, usuários, permissões, filiais, auditoria, backups e administração da plataforma.
- Credenciais de integrações criptografadas com AES-256-GCM; não há adaptadores funcionais de fornecedores ainda.
- Validações, consultas parametrizadas, rate limits e tratamento de erros.
- Testes: `cd backend && npm test`.

## Acesso de administração da plataforma
Não é atribuído automaticamente. Após cadastrar o usuário responsável e aplicar o schema, conceda o acesso com uma conexão administrativa direta ao banco:

```sql
INSERT INTO platform_admins(user_id)
SELECT id FROM users WHERE email = 'admin@empresa.com'
ON CONFLICT (user_id) DO NOTHING;
```

Use o e-mail real do responsável e proteja o acesso à conexão do banco. Esse mecanismo dá acesso aos endpoints `/api/settings/platform/*`.

## Limites e itens que exigem configuração
- Pagamentos, WhatsApp, e-mail e emissão fiscal precisam de fornecedor, contrato/credenciais e adaptador de API. O sistema não os marca como operacionais sem o adaptador.
- MFA, recuperação de senha por e-mail, faturamento/assinaturas, emissão fiscal certificada, RLS do PostgreSQL e revisão independente de segurança não estão implementados.
- Backups exportados são guardados no próprio PostgreSQL para permitir download e restauração autenticados; isso não substitui cópia independente do banco. Configure backups gerenciados/externos e teste recuperação antes de produção.
- A restauração é uma mesclagem dos dados empresariais suportados; nunca restaura hashes de senha nem sobrescreve sessões com credenciais.
- Limites do plano são aplicados nos módulos de dashboard, produtos, clientes e vendas. Recursos administrativos da empresa seguem o papel de proprietário/administrador.
- `npm test` executa verificações de senha/schema e, quando `DATABASE_URL` está configurada, um fluxo de integração real cobrindo sessão, isolamento de tenant, negação por permissão, filiais, estoque, cancelamento, backup e restauração.

Não use dados pessoais ou financeiros reais antes de completar configuração, revisão de segurança, LGPD, retenção, monitoramento, estratégia de backup fora do banco e publicação em infraestrutura apropriada.

## Segurança
- Troque `JWT_SECRET` por um segredo aleatório longo.
- Nunca publique o arquivo `.env`.
- Use HTTPS em produção.
- Restrinja acesso ao banco e configure backups externos testados.
- Revise políticas LGPD e retenção de dados.
- No Render, o frontend e a API usam domínios diferentes; o token de acesso fica no `sessionStorage` da aba e é enviado como Bearer para evitar bloqueio de cookies entre sites. Ele é removido ao sair ou ao expirar a sessão.
