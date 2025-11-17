const express = require("express");
const mysql = require("mysql2/promise");
const cors = require("cors");
const bcrypt = require("bcrypt");

require("dotenv").config();

const app = express();

const HOST = process.env.MYSQL_HOST;
const USER = process.env.MYSQL_USER;
const PASSWORD = process.env.MYSQL_PASSWORD;
const DB = process.env.MYSQL_DB;
const PORT = process.env.SERVER_PORT;

// Middlewares
app.use(
  cors({
    origin: "http://localhost:5173",
    methods: ["GET", "POST"],
    credentials: true,
  })
);
app.use(express.json());

// ✅ UM ÚNICO pool de conexões
const pool = mysql.createPool({
  host: HOST,
  user: USER,
  password: PASSWORD,
  database: DB,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
  acquireTimeout: 60000,
  timeout: 60000,
});

// Teste de conexão com o banco
pool
  .getConnection()
  .then((connection) => {
    console.log("Conectado ao MySQL!");
    connection.release();
  })
  .catch((err) => {
    console.error("ERRO DE CONEXÃO MYSQL:", err.message);
  });

// ✅ Rota de health check
app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "Servidor funcionando!",
    timestamp: new Date().toISOString(),
  });
});

// ✅ Rota para verificar estrutura da tabela db_login
app.get("/estrutura-tabela", async (req, res) => {
  try {
    const [results] = await pool.execute("DESCRIBE db_login");
    res.json({
      success: true,
      tabela: "db_login",
      colunas: results,
    });
  } catch (err) {
    console.error("Erro ao verificar tabela:", err);
    res.status(500).json({
      success: false,
      message: "Tabela não encontrada",
      error: err.message,
    });
  }
});

// ✅ Rota para verificar estrutura da tabela db_analises
app.get("/estrutura-analises", async (req, res) => {
  try {
    const [results] = await pool.execute("DESCRIBE db_analises");
    res.json({
      success: true,
      tabela: "db_analises",
      colunas: results,
    });
  } catch (error) {
    console.error("Erro ao verificar tabela db_analises:", error);
    res.status(500).json({
      success: false,
      message: "Erro ao verificar tabela",
      error: error.message,
    });
  }
});

// ✅ Rota para listar usuários (para testes)
app.get("/usuarios", async (req, res) => {
  try {
    const [results] = await pool.execute(
      "SELECT idUsuarios, email, area, created_at FROM db_login"
    );

    res.json({
      success: true,
      data: results,
      count: results.length,
    });
  } catch (err) {
    console.error("❌ Erro ao buscar usuários:", err);
    res.status(500).json({
      success: false,
      message: "Erro ao buscar usuários",
      error: err.message,
    });
  }
});

// ✅ Rota de CADASTRO CORRIGIDA - totalmente async/await
app.post("/cadastrar", async (req, res) => {
  console.log("Recebendo dados para cadastro:", req.body);

  const { email, senha, area } = req.body;

  // 🔒 Timeout para prevenir requisições penduradas
  req.setTimeout(30000, () => {
    console.log("Timeout na requisição de cadastro");
  });

  // Validação
  if (!email || !senha || !area) {
    return res.status(400).json({
      success: false,
      message: "Todos os campos são obrigatórios",
    });
  }

  if (!validateEmail(email)) {
    return res.status(400).json({
      success: false,
      message: "Formato de e-mail inválido",
    });
  }

  if (senha.length < 6) {
    return res.status(400).json({
      success: false,
      message: "A senha deve ter pelo menos 6 caracteres",
    });
  }

  let connection;
  try {
    // 🔒 Obtém uma conexão do pool
    connection = await pool.getConnection();

    console.log("Criptografando senha...");
    const saltRounds = 10;
    const senhaCriptografada = await bcrypt.hash(senha, saltRounds);

    console.log("Senha criptografada com sucesso");

    // ✅ Verifica se o email já existe ANTES de inserir
    const [existingUsers] = await connection.execute(
      "SELECT idUsuarios FROM db_login WHERE email = ?",
      [email]
    );

    if (existingUsers.length > 0) {
      return res.status(409).json({
        success: false,
        message: "Este e-mail já está cadastrado",
      });
    }

    // ✅ Insere o novo usuário
    const [result] = await connection.execute(
      "INSERT INTO db_login (email, password, area) VALUES (?, ?, ?)",
      [email, senhaCriptografada, area]
    );

    console.log("✅ Usuário cadastrado com sucesso! ID:", result.insertId);

    res.status(201).json({
      success: true,
      message: "Usuário cadastrado com sucesso!",
      data: {
        id: result.insertId,
        email: email,
        area: area,
      },
    });
  } catch (error) {
    console.error("ERRO no cadastro:", error);

    if (error.code === "ER_DUP_ENTRY") {
      return res.status(409).json({
        success: false,
        message: "Este e-mail já está cadastrado",
      });
    }

    if (error.code === "ER_NO_SUCH_TABLE") {
      return res.status(500).json({
        success: false,
        message: "Tabela 'db_login' não encontrada",
        error: error.message,
      });
    }

    return res.status(500).json({
      success: false,
      message: "Erro no banco de dados",
      error: error.message,
    });
  } finally {
    // 🔒 Libera a conexão de volta para o pool
    if (connection) {
      connection.release();
    }
  }
});

// ✅ Rota de LOGIN CORRIGIDA
app.post("/login", async (req, res) => {
  const { email, senha } = req.body;

  // Timeout
  req.setTimeout(30000, () => {
    console.log("Timeout na requisição de login");
  });

  // Validação
  if (!email || !senha) {
    return res.status(400).json({
      success: false,
      message: "E-mail e senha são obrigatórios",
    });
  }

  if (!validateEmail(email)) {
    return res.status(400).json({
      success: false,
      message: "Formato de e-mail inválido",
    });
  }

  try {
    const [results] = await pool.execute(
      "SELECT idUsuarios, email, password, area FROM db_login WHERE email = ?",
      [email]
    );

    console.log("Usuários encontrados:", results.length);

    if (results.length === 0) {
      return res.status(401).json({
        success: false,
        message: "E-mail ou senha incorretos",
      });
    }

    const usuario = results[0];
    console.log("Usuário encontrado:", usuario.email);

    const senhaValida = await bcrypt.compare(senha, usuario.password);
    console.log("Senha válida?", senhaValida);

    if (!senhaValida) {
      return res.status(401).json({
        success: false,
        message: "E-mail ou senha incorretos",
      });
    }

    console.log("Login bem-sucedido para:", usuario.email);

    res.json({
      success: true,
      message: "Login realizado com sucesso!",
      data: {
        id: usuario.idUsuarios,
        email: usuario.email,
        area: usuario.area,
      },
    });
  } catch (error) {
    console.error("ERRO no processo de login/DB:", error);
    return res.status(500).json({
      success: false,
      message: "Erro interno do servidor",
      error: error.message,
    });
  }
});

// Função de classificação
function classificar(cor, pontos, particulas, umidade) {
  let classificacoes = [];

  if (cor <= 150) classificacoes.push(1);
  else if (cor <= 180) classificacoes.push(2);
  else if (cor <= 300) classificacoes.push(3);
  else classificacoes.push(4);

  if (pontos < 20) classificacoes.push(1);
  else if (pontos == 20) classificacoes.push(2);
  else if (pontos <= 80) classificacoes.push(3);
  else classificacoes.push(4);

  if (particulas <= 5) classificacoes.push(1);
  else if (particulas <= 15) classificacoes.push(3);
  else classificacoes.push(4);

  if (umidade <= 0.06) classificacoes.push(1);
  else if (umidade <= 0.1) classificacoes.push(2);
  else if (umidade <= 0.12) classificacoes.push(3);
  else classificacoes.push(4);

  if (classificacoes.length === 0) return "Sem Classificação";

  const max_class = Math.max(...classificacoes);
  if (max_class === 1) return "Especial 1";
  else if (max_class === 2) return "Especial 2";
  else if (max_class === 3) return "Especial 3";
  else return "Standard";
}

// Rota para salvar a análise
app.post("/api/analises", async (req, res) => {
  try {
    const { analise, umidade, particulas, pontosPretos, cor } = req.body;
    if (!analise || !umidade || !particulas || !pontosPretos || !cor) {
      return res.status(400).json({ error: "Campos obrigatórios ausentes." });
    }

    const classif = classificar(
      parseFloat(cor),
      parseFloat(pontosPretos),
      parseFloat(particulas),
      parseFloat(umidade)
    );

    const data = new Date();

    const sql = `
      INSERT INTO db_analises (analise, umidade, particulas, pontos_pretos, cor, data, classif)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `;

    const [result] = await pool.execute(sql, [
      analise,
      umidade,
      particulas,
      pontosPretos,
      cor,
      data,
      classif,
    ]);

    res.status(201).json({
      message: "Análise registrada com sucesso!",
      id: result.insertId,
      classif,
    });
  } catch (error) {
    console.error("Erro ao salvar análise:", error);
    res
      .status(500)
      .json({ error: "Erro ao salvar análise no banco de dados." });
  }
});

// Rota para obter última análise
app.get("/api/ultima-analise", async (req, res) => {
  try {
    const sql = `
      SELECT id_analise, analise, umidade, particulas, pontos_pretos, cor, classif, data 
      FROM db_analises 
      ORDER BY data DESC 
      LIMIT 1
    `;

    const [results] = await pool.execute(sql);

    if (results.length === 0) {
      return res.status(404).json({
        success: false,
        message: "Nenhuma análise encontrada",
      });
    }

    const analise = results[0];

    res.json({
      success: true,
      id: analise.id_analise,
      analise: analise.analise,
      umidade: analise.umidade,
      particulas: analise.particulas,
      pontos_pretos: analise.pontos_pretos,
      cor: analise.cor,
      classif: analise.classif,
      data: analise.data,
    });
  } catch (error) {
    console.error("Erro ao buscar última análise:", error);
    res.status(500).json({
      success: false,
      message: "Erro ao buscar última análise",
      error: error.message,
    });
  }
});

// Função auxiliar para validar e converter valores
function validarParametro(valor, nomeCampo) {
  if (valor === undefined || valor === null || valor === "") {
    throw new Error(`Campo ${nomeCampo} é obrigatório`);
  }

  const valorConvertido = parseFloat(valor);
  if (isNaN(valorConvertido)) {
    throw new Error(`Campo ${nomeCampo} deve ser um número válido`);
  }

  return valorConvertido;
}

// Rota para atualizar análise e registrar alteração - CORRIGIDA
app.post("/api/alterar-analise", async (req, res) => {
  const connection = await pool.getConnection();

  try {
    console.log("📥 Recebendo dados para alteração:", req.body);

    const { id, analise, umidade, particulas, pontosPretos, cor, motivo } =
      req.body;

    // Validação rigorosa de todos os campos
    if (
      !id ||
      !analise ||
      umidade === undefined ||
      particulas === undefined ||
      pontosPretos === undefined ||
      cor === undefined ||
      !motivo
    ) {
      console.log("Campos faltando ou inválidos:", {
        id: !!id,
        analise: !!analise,
        umidade: umidade !== undefined,
        particulas: particulas !== undefined,
        pontosPretos: pontosPretos !== undefined,
        cor: cor !== undefined,
        motivo: !!motivo,
      });
      return res.status(400).json({
        success: false,
        error: "Todos os campos são obrigatórios.",
        details:
          "Certifique-se de que todos os campos estão preenchidos corretamente",
      });
    }

    if (motivo.length > 200) {
      return res.status(400).json({
        success: false,
        error: "O motivo deve ter no máximo 200 caracteres.",
      });
    }

    // Validar e converter todos os valores numéricos
    const umidadeNum = validarParametro(umidade, "umidade");
    const particulasNum = validarParametro(particulas, "particulas");
    const pontosPretosNum = validarParametro(pontosPretos, "pontosPretos");
    const corNum = validarParametro(cor, "cor");

    // Buscar dados atuais para registrar na tabela de alterações
    const [analiseAtual] = await connection.execute(
      "SELECT * FROM db_analises WHERE id_analise = ?",
      [id]
    );

    if (analiseAtual.length === 0) {
      return res.status(404).json({
        success: false,
        error: "Análise não encontrada.",
      });
    }

    const dadosAntigos = analiseAtual[0];
    console.log("Dados antigos encontrados:", dadosAntigos);

    // Calcular nova classificação
    const novaClassif = classificar(
      corNum,
      pontosPretosNum,
      particulasNum,
      umidadeNum
    );
    console.log("Nova classificação calculada:", novaClassif);

    // Iniciar transação
    await connection.beginTransaction();

    try {
      // 1. Registrar alteração na tabela db_analiseAlterada
      const sqlRegistrarAlteracao = `
        INSERT INTO db_analiseAlterada 
        (id_original, analise, umidade, particulas, pontos_pretos, cor, classif, motivo, data_alteracao)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `;

      const valoresRegistro = [
        dadosAntigos.id_analise,
        dadosAntigos.analise,
        dadosAntigos.umidade,
        dadosAntigos.particulas,
        dadosAntigos.pontos_pretos,
        dadosAntigos.cor,
        dadosAntigos.classif,
        motivo,
        new Date(),
      ];

      console.log("📝 Registrando alteração com valores:", valoresRegistro);

      await connection.execute(sqlRegistrarAlteracao, valoresRegistro);

      // 2. Atualizar registro atual na tabela db_analises
      const sqlAtualizarAnalise = `
        UPDATE db_analises 
        SET umidade = ?, particulas = ?, pontos_pretos = ?, cor = ?, classif = ?, data = ?
        WHERE id_analise = ?
      `;

      const valoresAtualizacao = [
        umidadeNum,
        particulasNum,
        pontosPretosNum,
        corNum,
        novaClassif,
        new Date(),
        id,
      ];

      console.log("🔄 Atualizando análise com valores:", valoresAtualizacao);

      await connection.execute(sqlAtualizarAnalise, valoresAtualizacao);

      await connection.commit();

      console.log("✅ Análise alterada com sucesso!");

      res.json({
        success: true,
        message: "Análise alterada com sucesso!",
        classif: novaClassif,
      });
    } catch (error) {
      await connection.rollback();
      console.error("Erro durante transação:", error);
      throw error;
    }
  } catch (error) {
    console.error("Erro ao alterar análise:", error);
    res.status(500).json({
      success: false,
      error: "Erro ao alterar análise no banco de dados.",
      details: error.message,
    });
  } finally {
    connection.release();
  }
});

// ✅ Rota para obter todas as análises do dia atual
app.get("/api/analises-dia", async (req, res) => {
  try {
    const sql = `
      SELECT id_analise, analise, umidade, particulas, pontos_pretos, cor, classif, data 
      FROM db_analises 
      WHERE DATE(data) = CURDATE()
      ORDER BY data DESC
    `;

    const [results] = await pool.execute(sql);

    res.json({
      success: true,
      analises: results,
      count: results.length,
    });
  } catch (error) {
    console.error("Erro ao buscar análises do dia:", error);
    res.status(500).json({
      success: false,
      message: "Erro ao buscar análises do dia",
      error: error.message,
    });
  }
});

// ✅ Rota para obter todas as análises (para a tabela)
app.get("/api/analises", async (req, res) => {
  try {
    const sql = `
      SELECT id_analise, analise, umidade, particulas, pontos_pretos, cor, classif, data 
      FROM db_analises 
      ORDER BY data DESC
    `;

    const [results] = await pool.execute(sql);

    res.json({
      success: true,
      analises: results,
      count: results.length,
    });
  } catch (error) {
    console.error("Erro ao buscar análises:", error);
    res.status(500).json({
      success: false,
      message: "Erro ao buscar análises",
      error: error.message,
    });
  }
});

// ✅ Rota para verificar se há novas análises (para o sistema de notificação)
app.get("/api/verificar-novas-analises", async (req, res) => {
  try {
    const { ultimo_id } = req.query;

    console.log("Verificando novas análises. Último ID:", ultimo_id);

    let sql;
    let params = [];

    if (ultimo_id && ultimo_id !== "null" && ultimo_id !== "undefined") {
      sql = `
        SELECT id_analise, analise, umidade, particulas, pontos_pretos, cor, classif, data 
        FROM db_analises 
        WHERE id_analise > ?
        ORDER BY data DESC
      `;
      params = [parseInt(ultimo_id)];
    } else {
      // Se não fornecer ultimo_id válido, retorna a última análise
      sql = `
        SELECT id_analise, analise, umidade, particulas, pontos_pretos, cor, classif, data 
        FROM db_analises 
        ORDER BY data DESC 
        LIMIT 1
      `;
    }

    const [results] = await pool.execute(sql, params);

    console.log(`${results.length} nova(s) análise(s) encontrada(s)`);

    res.json({
      success: true,
      novasAnalises: results,
      count: results.length,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    console.error("Erro ao verificar novas análises:", error);
    res.status(500).json({
      success: false,
      message: "Erro ao verificar novas análises",
      error: error.message,
    });
  }
});

// ✅ Função de validação de email
function validateEmail(email) {
  const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return re.test(email);
}

// ✅ Middleware de erro global
app.use((err, req, res, next) => {
  console.error("Erro não tratado:", err);
  res.status(500).json({
    success: false,
    message: "Erro interno do servidor",
  });
});

// ✅ Rota 404
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "Rota não encontrada: " + req.originalUrl,
  });
});

app.listen(PORT, () => {
  console.log(`Servidor rodando: http://localhost:${PORT}`);
  console.log(`Banco: ${DB}`);
  console.log(`Bcrypt: Ativado`);
  console.log(`Timeouts configurados`);
  console.log(`Pool único de conexões`);
});
