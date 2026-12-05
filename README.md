# Forensic Audit

Ferramenta portátil de auditoria técnica e triagem de segurança para Windows, desenvolvida em PowerShell. Funciona offline, diretamente pelo computador ou pendrive, sem instalação ou dependências externas obrigatórias.

## Funcionalidades

- 96 módulos de auditoria na versão 4.2.
- Inventário de hardware, software, processos, serviços, drivers e rede.
- Análise de configurações de segurança e eventos do Windows.
- Verificação de hashes SHA-256 e indicadores de ameaças locais.
- Classificação de ocorrências por gravidade e confiança.
- Auditorias rápida, completa e profunda.
- Relatórios HTML interativos, JSON e CSV, com comparação entre coletas.

## Requisitos

- Windows 10 ou 11 e Windows PowerShell 5.1.
- Privilégios administrativos recomendados para ampliar a cobertura.
- Navegador moderno para visualizar o relatório HTML.

## Como utilizar

1. Baixe ou clone este repositório.
2. Execute `Iniciar_Auditoria.bat`, preferencialmente como administrador.
3. Escolha um modo de auditoria no menu (opção `03` para auditoria profunda).
4. Consulte os achados na opção `10` e a cobertura na opção `15`.
5. Utilize a opção `14` para exportar o relatório, se desejar.

## Estrutura

```text
Core/       Motor de auditoria, detecção e relatórios
Database/   Catálogo de módulos, regras e indicadores locais
Modulos/    Consultas ao sistema
Templates/  Modelo de relatório HTML
Tests/      Testes e validações
```

## Privacidade e limitações

Utilize somente em computadores próprios ou autorizados. A ferramenta não realiza alterações intencionais no sistema auditado nem consultas web. O Windows pode registrar sua execução. Os relatórios são locais e podem conter informações sensíveis: não os publique no repositório.

Os achados são indicadores de triagem, não provas de infecção ou laudos periciais. A base de ameaças offline é limitada. Algumas consultas dependem de permissões, componentes disponíveis e versão do Windows.

## Status do projeto

Versão 4.2 — em desenvolvimento. A coleta foi testada em Windows 10; a homologação em outras versões e arquiteturas permanece pendente.
