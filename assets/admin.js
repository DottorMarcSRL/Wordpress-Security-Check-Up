/* Security Checkup by Dottor Marc: runs the checkup one step per request. */
( function () {
	'use strict';

	var button = document.getElementById( 'dmsc-start' );
	if ( ! button || ! window.dmscData ) {
		return;
	}
	var box = document.querySelector( '.dmsc-progress' );
	var bar = box.querySelector( 'progress' );
	var label = box.querySelector( '.dmsc-progress-label' );

	function call( action, extra ) {
		var body = new URLSearchParams( { action: action, nonce: dmscData.nonce } );
		Object.keys( extra || {} ).forEach( function ( k ) {
			body.append( k, extra[ k ] );
		} );
		return fetch( dmscData.ajax, { method: 'POST', credentials: 'same-origin', body: body } )
			.then( function ( r ) {
				return r.json();
			} )
			.then( function ( j ) {
				if ( ! j || ! j.success ) {
					throw new Error( action );
				}
				return j.data;
			} );
	}

	function fail() {
		label.textContent = dmscData.i18n.error;
		button.disabled = false;
	}

	button.addEventListener( 'click', function () {
		button.disabled = true;
		box.hidden = false;
		bar.value = 0;
		label.textContent = dmscData.i18n.starting;

		call( 'dmsc_start' )
			.then( function ( data ) {
				var labels = data.labels;
				var i = 0;
				function next() {
					if ( i >= labels.length ) {
						label.textContent = dmscData.i18n.saving;
						return call( 'dmsc_finish' ).then( function () {
							window.location.reload();
						} );
					}
					label.textContent = labels[ i ];
					bar.value = Math.round( ( i / labels.length ) * 100 );
					return call( 'dmsc_step', { index: i } ).then( function () {
						i++;
						return next();
					} );
				}
				return next();
			} )
			.catch( fail );
	} );
}() );
