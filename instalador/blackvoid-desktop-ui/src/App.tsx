import { useEffect, useState } from 'react';
import {
  ArrowLeft, ArrowRight, Check, CheckCircle2, ChevronRight, CircleHelp,
  Cpu, Download, Folder, HardDrive, Info, Layers3, Monitor, Package,
  RotateCcw, ShieldCheck, Terminal, X,
} from 'lucide-react';
import logo from './assets/logo.webp';

type SetupStep = 0 | 1 | 2 | 3;
type ComponentId = 'core' | 'desktop' | 'extras';

const steps = ['Bem-vindo', 'Configuração', 'Instalação', 'Concluído'];

function getSystem() {
  const agent = navigator.userAgent.toLowerCase();
  if (agent.includes('windows')) return { name: 'Windows', detail: 'Windows 10 ou superior', destination: 'C:\\Users\\usuario\\AppData\\Local\\BlackVoid' };
  if (agent.includes('linux')) return { name: 'Linux', detail: 'Distribuição Linux · x64', destination: '/home/usuario/.local/share/black-void' };
  return { name: 'Desktop', detail: 'Ambiente de pré-visualização', destination: '/home/usuario/.local/share/black-void' };
}

function Brand() {
  return <div className="brand"><img src={logo} alt="" /><span>BLACK<span className="brand-red">VOID</span><small>INSTALADOR DO SISTEMA</small></span></div>;
}

function StepRail({ current, onSelect }: { current: SetupStep; onSelect: (step: SetupStep) => void }) {
  return <div className="step-rail">{steps.map((label, index) => {
    const n = index as SetupStep;
    const done = current > n;
    return <button key={label} type="button" className={`step-link ${current === n ? 'current' : ''} ${done ? 'done' : ''}`} onClick={() => done && onSelect(n)} disabled={!done && current !== n} aria-current={current === n ? 'step' : undefined}>
      <span className="step-number">{done ? <Check size={14} /> : `0${index + 1}`}</span><span className="step-label">{label}</span>{current === n && <span className="step-now">AGORA</span>}
    </button>;
  })}</div>;
}

function ComponentRow({ id, title, description, size, checked, locked, onChange, icon }: {
  id: ComponentId; title: string; description: string; size: string; checked: boolean; locked?: boolean;
  onChange: (id: ComponentId) => void; icon: typeof Cpu;
}) {
  const Icon = icon;
  return <button type="button" className={`component-row ${checked ? 'selected' : ''}`} onClick={() => !locked && onChange(id)} aria-pressed={checked} disabled={locked}>
    <span className={`component-check ${checked ? 'checked' : ''}`}>{checked && <Check size={12} />}</span>
    <span className="component-symbol"><Icon size={17} /></span>
    <span className="component-copy"><strong>{title}{locked && <em>Obrigatório</em>}</strong><small>{description}</small></span>
    <span className="component-size">{size}</span>
  </button>;
}

function App() {
  const system = getSystem();
  const [step, setStep] = useState<SetupStep>(0);
  const [destination, setDestination] = useState(system.destination);
  const [components, setComponents] = useState<Record<ComponentId, boolean>>({ core: true, desktop: true, extras: false });
  const [simulation, setSimulation] = useState(false);
  const [progress, setProgress] = useState(0);
  const [notice, setNotice] = useState('');

  useEffect(() => {
    if (!simulation) return;
    if (progress >= 100) {
      setSimulation(false);
      setStep(3);
      return;
    }
    const timer = window.setTimeout(() => setProgress((value) => Math.min(value + 5, 100)), 75);
    return () => window.clearTimeout(timer);
  }, [simulation, progress]);

  const toggleComponent = (id: ComponentId) => setComponents((value) => ({ ...value, [id]: !value[id] }));
  const enabledCount = Object.values(components).filter(Boolean).length;
  const goBack = () => setStep((value) => Math.max(0, value - 1) as SetupStep);
  const beginSimulation = () => { setProgress(0); setSimulation(true); };
  const reset = () => { setStep(0); setProgress(0); setSimulation(false); };
  const showNotice = () => { setNotice('A seleção de pasta será conectada ao diálogo nativo do Tauri.'); window.setTimeout(() => setNotice(''), 3200); };

  const title = step === 0 ? 'Instale o Black Void.' : step === 1 ? 'Prepare a instalação.' : step === 2 ? 'Revise antes de continuar.' : 'Fluxo demonstrado.';
  const subtitle = step === 0
    ? 'O assistente prepara o ambiente para receber o sistema.'
    : step === 1
      ? 'Defina onde instalar e quais componentes incluir.'
      : step === 2
        ? 'Confira as opções selecionadas para esta configuração.'
        : 'A prévia terminou sem alterar arquivos ou configurações.';

  return <div className="installer-shell">
    <aside className="installer-sidebar">
      <Brand />
      <div className="sidebar-divider" />
      <div className="side-kicker">ASSISTENTE DE INSTALAÇÃO</div>
      <StepRail current={step} onSelect={setStep} />
      <div className="sidebar-bottom">
        <div className="platform-card"><div className="platform-icon"><Monitor size={17} /></div><div><span>PLATAFORMA DETECTADA</span><strong>{system.name}</strong><small>{system.detail}</small></div></div>
        <div className="sidebar-safe"><ShieldCheck size={15} /><span>Instalação local e segura</span></div>
        <div className="sidebar-version">BLACK VOID <span>·</span> SETUP 0.1</div>
      </div>
    </aside>

    <main className="installer-main">
      <header className="topbar">
        <div className="breadcrumb"><span>Black Void</span><ChevronRight size={14} /><strong>Instalador</strong></div>
        <button className="help-button" onClick={showNotice}><CircleHelp size={16} /><span>Ajuda</span></button>
      </header>

      <div className="content-wrap">
        <div className="heading-row"><div><p className="eyebrow"><span />INSTALAÇÃO DO SISTEMA</p><h1>{title}</h1><p className="subtitle">{subtitle}</p></div><div className="step-counter"><strong>0{step + 1}</strong><span> / 04</span></div></div>

        {step === 0 && <div className="welcome-layout">
          <section className="welcome-panel">
            <div className="welcome-visual"><div className="visual-grid" /><div className="loader-stage"><div className="loader" aria-hidden="true" /></div></div>
            <div className="welcome-copy"><div className="status-line"><span className="status-dot" />ASSISTENTE PRONTO</div><h2>Uma instalação.<br />Um sistema sob seu controle.</h2><p>Configure o destino e os módulos do Black Void. O instalador final será conectado aos comandos nativos do seu projeto.</p><button className="primary-button" onClick={() => setStep(1)}>Começar configuração <ArrowRight size={16} /></button></div>
          </section>
          <aside className="welcome-aside"><div className="aside-heading"><span>COMPATIBILIDADE</span><CheckCircle2 size={16} /></div><div className="platform-row"><span className="platform-dot" /><div><strong>Windows</strong><small>Build nativo via Tauri</small></div><span className="platform-ready">PREPARADO</span></div><div className="platform-row"><span className="platform-dot" /><div><strong>Linux</strong><small>Build nativo via Tauri</small></div><span className="platform-ready">PREPARADO</span></div><div className="aside-note"><Info size={15} /><p>Esta interface é multiplataforma. O instalador real depende do pacote e das regras de distribuição que serão integradas ao backend Rust.</p></div><div className="aside-foot"><span>IDIOMA</span><strong>Português (Brasil)</strong></div></aside>
        </div>}

        {step === 1 && <div className="setup-layout">
          <section className="form-panel">
            <div className="section-title"><div><span className="section-index">A</span><h2>Local de instalação</h2></div><span className="recommended">DESTINO LOCAL</span></div>
            <p className="panel-description">Escolha a pasta onde os arquivos do sistema serão organizados.</p>
            <div className="path-control"><Folder size={17} /><input aria-label="Pasta de instalação" value={destination} onChange={(event) => setDestination(event.target.value)} /><button onClick={showNotice}>Procurar</button></div>
            <div className="path-hint"><Info size={13} />O seletor de pastas nativo será ligado ao Tauri na integração.</div>

            <div className="section-title components-title"><div><span className="section-index">B</span><h2>Componentes</h2></div><span className="selected-count">{enabledCount} selecionados</span></div>
            <p className="panel-description">A lista abaixo é provisória; confirme os nomes e dependências do produto.</p>
            <div className="component-list">
              <ComponentRow id="core" title="Núcleo do sistema" description="Arquivos principais e serviços base" size="Obrigatório" checked={components.core} locked onChange={toggleComponent} icon={Cpu} />
              <ComponentRow id="desktop" title="Interface desktop" description="Aplicação gráfica para Windows e Linux" size="Incluído" checked={components.desktop} onChange={toggleComponent} icon={Monitor} />
              <ComponentRow id="extras" title="Ferramentas complementares" description="Utilitários opcionais do sistema" size="Opcional" checked={components.extras} onChange={toggleComponent} icon={Layers3} />
            </div>
            <div className="panel-footer"><button className="back-button" onClick={goBack}><ArrowLeft size={15} />Voltar</button><button className="primary-button" disabled={!destination.trim()} onClick={() => setStep(2)}>Revisar instalação <ArrowRight size={16} /></button></div>
          </section>
          <aside className="summary-panel"><div className="summary-top"><span className="summary-icon"><Package size={17} /></span><div><p>RESUMO</p><h3>Seu pacote</h3></div></div><div className="summary-line"><span>Sistema</span><strong>Black Void</strong></div><div className="summary-line"><span>Plataforma</span><strong>{system.name} · x64</strong></div><div className="summary-line"><span>Componentes</span><strong>{enabledCount}</strong></div><div className="summary-line"><span>Destino</span><strong className="summary-path" title={destination}>{destination || 'Selecione uma pasta'}</strong></div><div className="summary-divider" /><div className="size-estimate"><HardDrive size={15} /><span>Tamanho estimado</span><strong>A confirmar</strong></div><div className="summary-footnote">Os valores dependem dos artefatos reais do sistema.</div></aside>
        </div>}

        {step === 2 && <div className="review-layout">
          <section className="review-panel"><div className="review-banner"><div className="review-icon"><Download size={19} /></div><div><span>CONFIGURAÇÃO PRONTA</span><h2>Confira os detalhes.</h2></div></div>
            <div className="review-list"><div className="review-row"><span>Plataforma</span><strong>{system.name} · x64</strong><button onClick={() => setStep(1)}>Editar</button></div><div className="review-row"><span>Pasta de destino</span><strong className="review-path">{destination}</strong><button onClick={() => setStep(1)}>Editar</button></div><div className="review-row"><span>Componentes</span><strong>{enabledCount} selecionados</strong><button onClick={() => setStep(1)}>Editar</button></div></div>
            <div className="review-modules"><span>SELEÇÃO DE COMPONENTES</span>{(['core', 'desktop', 'extras'] as ComponentId[]).map((id) => <div key={id} className={`review-module ${components[id] ? '' : 'module-off'}`}><span className="module-check">{components[id] ? <Check size={12} /> : <X size={12} />}</span>{id === 'core' ? 'Núcleo do sistema' : id === 'desktop' ? 'Interface desktop' : 'Ferramentas complementares'}<small>{components[id] ? 'Selecionado' : 'Ignorado'}</small></div>)}</div>
            <div className="panel-footer"><button className="back-button" onClick={goBack}><ArrowLeft size={15} />Voltar</button><button className="primary-button" onClick={beginSimulation} disabled={simulation}>{simulation ? 'Simulação em andamento' : 'Simular instalação'}<ArrowRight size={16} /></button></div>
          </section>
          <aside className="review-aside"><div className="review-aside-icon"><Terminal size={19} /></div><h3>Integração pendente</h3><p>A interface está pronta para receber o fluxo Rust. Nesta etapa, o botão executa somente uma simulação visual.</p><div className="integration-tags"><span>Rust</span><span>Tauri</span><span>React</span></div><div className="no-write-note"><ShieldCheck size={15} /><span>Nenhum arquivo será criado ou alterado.</span></div></aside>
        </div>}

        {step === 3 && <div className="complete-layout"><section className="complete-panel"><div className="complete-check"><Check size={28} /></div><p className="eyebrow"><span />SIMULAÇÃO CONCLUÍDA</p><h2>O fluxo visual está pronto.</h2><p>A interface percorreu as etapas de instalação, mas não baixou nem instalou arquivos. Conecte aqui o instalador real em Rust.</p><div className="complete-details"><div><span>DESTINO CONFIGURADO</span><strong>{destination}</strong></div><div><span>COMPONENTES SELECIONADOS</span><strong>{enabledCount}</strong></div><div><span>ARQUIVOS ALTERADOS</span><strong>Nenhum</strong></div></div><button className="primary-button" onClick={reset}><RotateCcw size={15} />Voltar ao início</button></section><aside className="complete-aside"><div className="complete-logo"><img src={logo} alt="" /></div><h3>Próxima etapa</h3><p>Trocar a simulação pelo comando Tauri que verifica pré-requisitos, valida o destino e executa o pacote específico de Windows ou Linux.</p><div className="integration-tags"><span>Sem privilégios implícitos</span><span>Progresso via eventos</span></div></aside></div>}

        <footer className="installer-footer"><span><i />Modo de pré-visualização — a instalação real ainda não está conectada</span><span>BLACK VOID <b>·</b> DESKTOP SETUP</span></footer>
      </div>
    </main>
    {notice && <div className="toast" role="status"><Info size={15} />{notice}<button onClick={() => setNotice('')} aria-label="Fechar aviso"><X size={14} /></button></div>}
  </div>;
}

export default App;
