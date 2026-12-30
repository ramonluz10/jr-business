# SEM NOME — MVP funcional

Primeira versão executável de uma plataforma SaaS multiempresa. Inclui autenticação, cadastro de empresas, isolamento por `company_id`, dashboard, produtos/estoque, clientes e registro de vendas com baixa de estoque.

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
# Edite DATABASE_URL e JWT_SECRET
npm install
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

## Publicação gratuita no Render
O arquivo `render.yaml` configura o frontend, a API e o PostgreSQL no plano gratuito do Render. Para publicar, conecte o repositório GitHub `ramonluz10/jr-business` a um novo Blueprint no Render e aplique a configuração.

O plano gratuito é temporário e limitado: a API pode dormir após inatividade, e o PostgreSQL gratuito expira após 30 dias. Não use esta configuração para produção nem para dados reais; exporte os dados antes da expiração ou migre para um banco pago.

## Primeiro acesso
Na tela de login, escolha **Criar empresa** e informe nome da empresa, seu nome, e-mail e senha. Isso cria a empresa e o primeiro usuário como proprietário.

## O que está implementado
- Cadastro de empresa e proprietário.
- Login com senha armazenada em bcrypt.
- JWT e middleware de autenticação.
- Isolamento de registros por empresa no backend.
- Dashboard com totais calculados no PostgreSQL.
- CRUD de produtos e clientes.
- Registro de venda com transação SQL e baixa de estoque.
- Validações básicas, consultas parametrizadas e tratamento de erros.

## Limites desta versão
Este é um MVP inicial, não um ERP pronto para produção. Ainda precisam ser desenvolvidos e auditados: recuperação de senha, MFA, gestão granular de permissões, RLS no PostgreSQL, auditoria completa, backups automatizados e testes de segurança, emissão fiscal, pagamentos/assinaturas, RH, compras, chamados e automações. Não use dados sensíveis de clientes reais antes de uma revisão de segurança e implantação adequada.

## Segurança
- Troque `JWT_SECRET` por um segredo aleatório longo.
- Nunca publique o arquivo `.env`.
- Use HTTPS em produção.
- Restrinja acesso ao banco e configure backups testados.
- Revise políticas LGPD e retenção de dados.
