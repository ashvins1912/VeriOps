import React from 'react';
import {createRoot} from 'react-dom/client';
import App from './App.jsx';
import EnterpriseApp from './EnterpriseApp.jsx';
import './styles.css';
import './product-ui.css';
createRoot(document.getElementById('root')).render(<React.StrictMode>{location.pathname==='/enterprise'?<EnterpriseApp/>:<App/>}</React.StrictMode>);
