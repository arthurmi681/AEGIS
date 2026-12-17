# Black Void — instalador desktop (UI starter)

Protótipo de interface de instalação em **Rust + Tauri 2 + React + TypeScript**, com foco em Windows e Linux. A organização visual adapta a referência fornecida: navegação lateral, etapas, cartões e resumo; a paleta usa preto e o vermelho `#7f0000b8`. A logo foi aproveitada. A imagem de fundo do ZIP não é aplicada à tela do instalador.

## Executar

```bash
npm install
npm run dev          # prévia web da interface em http://127.0.0.1:1420
npm run tauri:dev    # janela desktop durante desenvolvimento
npm run build        # typecheck + bundle web
npm run tauri:build  # pacote desktop, requer toolchain Rust/Tauri nativa
```

Para compilar o app desktop, instale Rust/Cargo e as dependências de build do Tauri 2 para o sistema operacional de destino. O frontend pode ser inspecionado no navegador sem compilar Rust.

## O que está implementado

- Assistente visual de quatro etapas: boas-vindas, configuração, revisão e conclusão.
- Janela Tauri configurada como transparente; camada escura translúcida com `backdrop-filter: blur(2px)`. A composição final depende do suporte do compositor/gerenciador de janelas do Windows ou Linux.
- Detecção visual indicativa da plataforma via user-agent e sugestão de diretório para Linux/Windows.
- Edição do destino, seleção dos componentes exibidos, resumo e navegação entre etapas.
- Simulação de progresso que **não baixa, grava, altera ou instala arquivos**.
- Layout fluido para janela desktop e viewport estreita; estados de foco e movimento reduzido.
- Logo em `src/assets/logo.webp`; referência original preservada em `src/assets/style-reference.jpg`.

## Integração a fazer

O ZIP fornecido continha imagens, mas nenhum backend, manifesto de pacote, comandos de instalação ou lista confirmada de componentes. Por isso, “Núcleo do sistema”, “Interface desktop”, “Ferramentas complementares”, os caminhos sugeridos e todo o progresso são exemplos de interface, não contrato do produto.

1. Em `src/App.tsx`, substitua `beginSimulation` e o efeito que avança `progress` pela chamada ao comando Rust do instalador.
2. Implemente no Rust a validação de plataforma, destino e dependências; mantenha a confirmação de privilégios explícita. Não use shell ou elevação implícita com valores vindos do frontend.
3. Emita eventos Tauri de progresso e erro para a interface; substitua a tela final de simulação por sucesso real ou por uma falha recuperável.
4. Ligue `showNotice` ao seletor de diretório nativo e confirme no backend que o caminho continua válido antes da instalação.
5. Troque os rótulos, módulos, tamanho e versões ilustrativos pelos dados reais do sistema.
6. Configure os ícones finais do bundle em `src-tauri/tauri.conf.json` antes de distribuir os instaladores.

Não há persistência, telemetria, download, instalação nem chamada de backend neste starter. A tela informa explicitamente essas limitações ao usuário.
